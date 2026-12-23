from frameworks.Framework import Framework

# reporter.json criticality: H is the top level (there is no separate "critical").
HIGH = 'H'

# SHIP KPI -> the existing IAM checks it counts. Each check flags one resource.
UNUSED_KPIS = [
    ('unusedAccessKeys', 'IAM users with unused access keys', ['iamActiveKeyUnused']),
    ('unusedRoles', 'Unused IAM roles', ['unusedRole']),
    ('unusedPasswords', 'Console passwords unused 90+ days', ['consoleLastAccess90', 'consoleLastAccess365']),
]

NOT_EVALUATED = 'notEvaluated'


class PBMY(Framework):
    def __init__(self, data):
        super().__init__(data)

    def apiExtras(self):
        # Reads self.controls, so call it after generateMappingInformation().
        return {'kpi': self.kpi()}

    def kpi(self):
        """SHIP KPI block, counted from findings already in this report. No AWS call."""
        services = self._services()
        out = []
        if services:
            out.append(self._kpi('openHighFindings', 'Open high severity findings',
                                 sum(self._count(s, c) for s, c in self._highChecks(services))))
            out.append(self._kpi('failedHighControls', 'Failed controls with a high finding',
                                 sum(1 for c in self.controls if self._isFailedHigh(c))))
        else:
            out.append(self._kpi('openHighFindings', 'Open high severity findings', None, 'No service was scanned.'))
            out.append(self._kpi('failedHighControls', 'Failed controls with a high finding', None, 'No service was scanned.'))

        for kid, label, checks in UNUSED_KPIS:
            if 'iam' in services:
                out.append(self._kpi(kid, label, sum(self._count('iam', c) for c in checks)))
            else:
                out.append(self._kpi(kid, label, None, 'IAM was not scanned.'))

        # shortcut: securityhub.shubOpenCriticalExposures holds the count only in its
        # message, per Region; count it here once the check records a number.
        out.append(self._kpi('openExposureFindings', 'Open critical exposure findings', None,
                             'Not counted here yet: see the Security Hub check shubOpenCriticalExposures.'))
        return out

    @staticmethod
    def _kpi(kid, label, value, note=''):
        return {'id': kid, 'label': label, 'value': value,
                'status': NOT_EVALUATED if value is None else 'evaluated', 'note': note}

    def _services(self):
        # self.data is api-full.json while it is built: skip framework_* and __* keys.
        return {k for k, v in (self.data or {}).items()
                if not k.startswith(('framework_', '__')) and isinstance(v, dict)
                and isinstance(v.get('summary'), dict)}

    def _summary(self, serv):
        return self.data.get(serv, {}).get('summary', {}) if serv in self._services() else {}

    def _highChecks(self, services):
        for serv in sorted(services):
            for check, card in self._summary(serv).items():
                if isinstance(card, dict) and card.get('criticality') == HIGH:
                    yield serv, check

    def _count(self, serv, check):
        card = self._summary(serv).get(check)
        if not isinstance(card, dict):
            return 0
        return sum(len(v) for v in (card.get('__affectedResources') or {}).values())

    def _isFailedHigh(self, control):
        if control.get('status') != -1:
            return False
        return any(c['status'] == 'fail'
                   and self._summary(c['service']).get(c['check'], {}).get('criticality') == HIGH
                   for c in control.get('checks', []))
