import re

import botocore

from services.Evaluator import Evaluator

# Windows services that accept interactive remote logins (lower-cased service names)
REMOTE_LOGIN_SERVICES = {'termservice': 'RDP (TermService)', 'sshd': 'OpenSSH (sshd)'}

# Default listener ports of self-managed databases / caches / search engines
DATASTORE_PORTS = {3306: 'MySQL/MariaDB', 5432: 'PostgreSQL', 1433: 'SQL Server', 1521: 'Oracle',
                   27017: 'MongoDB', 6379: 'Redis/Valkey', 11211: 'Memcached', 9042: 'Cassandra',
                   9200: 'Elasticsearch/OpenSearch'}
# An ingress permission counts only when it targets a narrow, explicit port range
# (all-traffic / wide ranges are not evidence of a data store).
DATASTORE_MAX_RANGE = 10
# Server packages / Windows programs in SSM Inventory AWS:Application (client
# libraries and tools such as mysql-client / postgresql-libs do not match).
DATASTORE_PACKAGES = [re.compile(p) for p in (
    r'^(mysql|mysql-community|mariadb|percona-server)-server(-[\d.]+)?$',
    r'^postgresql\d*-server$', r'^postgresql-\d+$',
    r'^redis\d*$', r'^redis-server$', r'^valkey(-server)?$',
    r'^mongodb(-org)?-server$', r'^memcached$', r'^cassandra$', r'^elasticsearch$', r'^opensearch$',
    r'^oracle-database-(ee|se2|xe|free)',
    r'^microsoft sql server 20\d\d \(64-bit\)$',
)]

# Well-known message broker ports, for EC2LikelySelfManagedMessaging. Databases,
# caches and search engines are not here: selfManagedDataStoreOnEc2 flags them.
MESSAGING_PORTS = {9092: 'Kafka', 5672: 'RabbitMQ'}
# Same cut-off as DATASTORE_MAX_RANGE: all-traffic and wide ranges say nothing
# about the engine, so they are ignored.
MESSAGING_MAX_RANGE = DATASTORE_MAX_RANGE
# Broker server packages / Windows programs in SSM Inventory AWS:Application,
# matched on the lower-cased name. Client libraries and tools (librdkafka,
# python3-kafka, kafkacat, rabbitmq-c, amqp-tools) do not match.
MESSAGING_PACKAGES = {
    'Kafka': [re.compile(p) for p in (
        # kafka, kafka-server, apache-kafka, kafka_2.13, kafka_2.13-3.6.0
        r'^(apache-)?kafka(_[\d.]+)?(-server)?(-[\d.]+)?$',
        # confluent-server, confluent-kafka-2.12, confluent-kafka-server, confluent-community-2.13
        r'^confluent-(server|kafka|platform|community)(-server)?(-[\d.]+)?$')],
    'RabbitMQ': [re.compile(p) for p in (r'^rabbitmq-server$', r'^rabbitmq server( [\d.]+)?$')],
}


def messagingPorts(groups):
    """['Kafka 9092 (sg-1)', ...] for TCP ingress rules (any source) on the
    ports of MESSAGING_PORTS. 'All traffic' and wide ranges are skipped."""
    hits = []
    for group in groups or []:
        gid = group.get('GroupId', '')
        for perm in group.get('IpPermissions', []) or []:
            if str(perm.get('IpProtocol')) != 'tcp':
                continue
            lo, hi = perm.get('FromPort'), perm.get('ToPort')
            if not isinstance(lo, int) or not isinstance(hi, int) or hi - lo > MESSAGING_MAX_RANGE:
                continue
            for port, name in MESSAGING_PORTS.items():
                hit = f"{name} {port} ({gid})"
                if lo <= port <= hi and hit not in hits:
                    hits.append(hit)
    return hits


class Ec2SSM(Evaluator):
    """Check if an EC2 instance is managed by AWS Systems Manager.

    ssmManagedSet is None when ssm:DescribeInstanceInformation could not be read
    (ssmError holds the error code); pingStatus maps instance ID -> PingStatus."""

    def __init__(self, instanceId, ssmManagedSet, instanceData=None, ssmError=None, pingStatus=None,
                 ssmClient=None, platformType=None, securityGroups=None, securityGroupsError=None):
        super().__init__()
        self.instanceId = instanceId
        self.ssmManagedSet = ssmManagedSet
        self.instanceData = instanceData
        self.ssmError = ssmError
        self.pingStatus = pingStatus or {}
        self.ssmClient = ssmClient
        self.platformType = platformType or {}
        self.securityGroups = securityGroups
        self.securityGroupsError = securityGroupsError

        self._resourceName = instanceId

        self.init()

    def _checkSSMManaged(self):
        """Flag instances not registered with SSM (no patching/compliance visibility)"""
        if self.ssmManagedSet is None:
            return  # lookup failed - skip rather than flag every instance
        if self.instanceId not in self.ssmManagedSet:
            self.results['EC2SSMNotManaged'] = [-1, 'Not managed']

    def _checkEc2InstanceWithKeyPair(self):
        """Running instance that Session Manager can reach (SSM-managed, agent Online)
        but was still launched with an SSH key pair. KeyName only reflects the
        launch-time key - whether sshd still accepts it cannot be seen from the API."""
        key = 'ec2InstanceWithKeyPair'
        inst = self.instanceData
        if not inst or (inst.get('State') or {}).get('Name') != 'running':
            return
        keyName = inst.get('KeyName')
        if not keyName:
            self.results[key] = [1, 'No key pair']
            return
        if self.ssmManagedSet is None:
            self.results[key] = [0, f"Unable to evaluate ({self.ssmError or 'SSM managed instances not readable'}); key pair '{keyName}'"]
            return
        if self.instanceId not in self.ssmManagedSet:
            self.results[key] = [0, f"Key pair '{keyName}'; not SSM-managed, so the SSH key may be the only access path"]
            return
        ping = self.pingStatus.get(self.instanceId)
        if ping and ping != 'Online':
            self.results[key] = [0, f"Key pair '{keyName}'; SSM agent PingStatus={ping}"]
            return
        self.results[key] = [-1, f"Key pair '{keyName}' while Session Manager is available; remove the key from authorized_keys and launch without a key pair"]

    def _listInventory(self, typeName):
        entries, token, meta = [], None, {}
        while True:
            kwargs = {'InstanceId': self.instanceId, 'TypeName': typeName, 'MaxResults': 50}
            if token:
                kwargs['NextToken'] = token
            resp = self.ssmClient.list_inventory_entries(**kwargs)
            entries.extend(resp.get('Entries', []) or [])
            if resp.get('CaptureTime'):
                meta['CaptureTime'] = resp['CaptureTime']
            token = resp.get('NextToken')
            if not token:
                return entries, meta

    def _applicationInventory(self):
        """(entries, note) from SSM Inventory AWS:Application, read once per
        instance and shared by selfManagedDataStoreOnEc2 and
        EC2LikelySelfManagedMessaging. entries is None when there is no inventory
        to read (not SSM-managed, not collected, or the call failed); note then
        says why, e.g. '; inventory not readable (AccessDeniedException)'."""
        if self.ssmClient is None or not self.ssmManagedSet or self.instanceId not in self.ssmManagedSet:
            return None, ''
        try:
            entries, _ = self._memo('inventory::AWS:Application', lambda: self._listInventory('AWS:Application'))
        except botocore.exceptions.ClientError as e:
            return None, f"; inventory not readable ({e.response['Error']['Code']})"
        except botocore.exceptions.BotoCoreError as e:
            return None, f"; inventory not readable ({type(e).__name__})"
        if not entries:
            return None, '; AWS:Application inventory not collected'
        return entries, ''

    def _checkEc2SshdRunning(self):
        """SSM-managed instance (Session Manager available) still running an
        interactive remote-login service. Uses SSM Inventory AWS:Service, which
        Systems Manager collects for Windows only - Linux daemons are not inventoried,
        so Linux/macOS instances are reported as not evaluable."""
        key = 'ec2SshdRunning'
        inst = self.instanceData
        if not inst or (inst.get('State') or {}).get('Name') != 'running':
            return
        if self.ssmManagedSet is None:
            self.results[key] = [0, f"Unable to evaluate ({self.ssmError or 'SSM managed instances not readable'})"]
            return
        if self.instanceId not in self.ssmManagedSet:
            self.results[key] = [0, 'Not evaluable: not SSM-managed (no inventory)']
            return
        platform = self.platformType.get(self.instanceId)
        if platform != 'Windows':
            self.results[key] = [0, f"Not evaluable: SSM AWS:Service inventory is Windows-only (platform {platform or 'unknown'})"]
            return
        if self.ssmClient is None:
            return
        try:
            entries, meta = self._listInventory('AWS:Service')
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response['Error']['Code']})"]
            return
        if not entries:
            self.results[key] = [0, 'Unable to evaluate (AWS:Service inventory not collected)']
            return

        running = sorted({REMOTE_LOGIN_SERVICES[str(e.get('Name', '')).lower()] for e in entries
                          if str(e.get('Name', '')).lower() in REMOTE_LOGIN_SERVICES
                          and str(e.get('Status', '')).lower() == 'running'})
        captured = f" (inventory {meta['CaptureTime']})" if meta.get('CaptureTime') else ''
        if running:
            self.results[key] = [-1, f"{', '.join(running)} running while Session Manager is available{captured}"]
        else:
            self.results[key] = [1, f"No RDP/SSH service running{captured}"]

    def _datastorePorts(self):
        hits = set()
        for sg in self.securityGroups or []:
            for perm in sg.get('IpPermissions', []) or []:
                if str(perm.get('IpProtocol')) != 'tcp':
                    continue
                lo, hi = perm.get('FromPort'), perm.get('ToPort')
                if lo is None or hi is None or hi - lo > DATASTORE_MAX_RANGE:
                    continue
                for port, name in DATASTORE_PORTS.items():
                    if lo <= port <= hi:
                        hits.add(f"{name} {port} ({sg.get('GroupId')})")
        return sorted(hits)

    def _checkSelfManagedDataStoreOnEc2(self):
        """Heuristic: the instance runs a self-managed database / cache. Evidence:
        (a) SSM Inventory AWS:Application lists a database / cache server package
        (SSM-managed instances only), or (b) an attached security group explicitly
        opens a default data-store port (narrow TCP range). When inventory is
        available and shows no server package, the port evidence alone is INFO
        (e.g. a proxy, or a security group shared with a managed database)."""
        key = 'selfManagedDataStoreOnEc2'
        inst = self.instanceData
        if not inst:
            return
        if self.securityGroups is None:
            # the check only runs when selected, so None means the groups were not readable
            self.results[key] = [0, f"Unable to evaluate ({self.securityGroupsError or 'security groups not readable'})"]
            return
        ports = self._datastorePorts()

        packages = None
        entries, invNote = self._applicationInventory()
        if entries is not None:
            packages = sorted({str(e.get('Name', '')) for e in entries
                               if any(p.search(str(e.get('Name', '')).lower()) for p in DATASTORE_PACKAGES)})

        if packages:
            self.results[key] = [-1, f"Data store server package(s) installed: {', '.join(packages[:5])}" +
                                 (f"; security group opens {', '.join(ports[:3])}" if ports else '')]
        elif ports and packages is not None:
            self.results[key] = [0, f"Security group opens {', '.join(ports[:5])} but SSM Inventory shows no data store server package"]
        elif ports:
            if invNote:
                why = invNote
            elif self.ssmManagedSet is None:
                why = f"; SSM managed instances not readable ({self.ssmError or 'unknown error'}), no inventory"
            else:
                why = '; instance not SSM-managed, no inventory'
            self.results[key] = [-1, f"Security group opens data store port(s) {', '.join(ports[:5])} (port heuristic{why})"]
        else:
            self.results[key] = [1, f"No data store ports or packages detected{invNote}"]

    def _checkEC2LikelySelfManagedMessaging(self):
        """Kafka / RabbitMQ broker on the instance. SSM Inventory first: a broker
        server package is 'Confirmed by SSM Inventory', with or without an open
        port (brokers often listen on other ports, or are reached through a wide
        or security-group-to-group rule). Inventory present but no broker package:
        an open broker port is only INFO (a proxy, a client, or a broker not
        installed from a package). No inventory (not SSM-managed, not collected,
        call failed): the port heuristic, marked 'Likely'. The text starts with
        the evidence so the Modernize page can show Confirmed or Likely."""
        key = 'EC2LikelySelfManagedMessaging'
        if not self.instanceData:
            return
        ports = messagingPorts(self.securityGroups)   # None (unreadable) -> no ports
        entries, invNote = self._applicationInventory()

        if entries is not None:
            found = {}
            for e in entries:
                name = str(e.get('Name', ''))
                for engine, patterns in MESSAGING_PACKAGES.items():
                    if any(p.search(name.lower()) for p in patterns):
                        found.setdefault(engine, set()).add(name)
            if found:
                # Engines in MESSAGING_PORTS order; ports only of confirmed engines,
                # so the text never names an engine that is not confirmed.
                engines = [e for e in MESSAGING_PORTS.values() if e in found]
                text = 'Confirmed by SSM Inventory: ' + ', '.join(
                    f"{e} ({', '.join(sorted(found[e])[:3])})" for e in engines)
                shown = [h for h in ports if h.split(' ', 1)[0] in found]
                if shown:
                    text += '; security group accepts ' + ', '.join(shown)
                self.results[key] = [-1, text]
            elif ports:
                self.results[key] = [0, f"Security group accepts {', '.join(ports)} but SSM Inventory shows no "
                                        "broker server package, so it is not flagged: likely a proxy or a client. "
                                        "A broker installed from a tarball is not in inventory; check the instance"]
            return

        if ports:
            if invNote:
                why = invNote[2:]
            elif self.ssmManagedSet is None:
                why = f"SSM managed instances not readable ({self.ssmError or 'unknown error'}), no inventory"
            else:
                why = 'instance not SSM-managed, no inventory'
            self.results[key] = [-1, f"Likely, from security group ports only ({why}): "
                                     f"security group accepts {', '.join(ports)}"]
