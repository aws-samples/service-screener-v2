#!/bin/bash
###############################################################################
# Amazon FSx simulation resources for the Prowler-gap rules (lane notes L5).
#
#   ssv2-pg-bad-openzfs   OpenZFS, CopyTagsToBackups + CopyTagsToVolumes off
#   ssv2-pg-good-openzfs  OpenZFS, both on
#   ssv2-pg-bad-windows   Windows SINGLE_AZ_2 (fsxWindowsSingleAz)
#   ssv2-pg-good-windows  Windows MULTI_AZ_1 in 2 subnets
# The Windows file systems name a placeholder AWS Managed Microsoft AD ID; on a
# real account set PG_FSX_AD_ID to a directory you own, or they SKIP.
#
# Each rule runs in its own subshell: a failure prints "SKIP <rule>: ..." and
# the script still exits 0. IDs go to resources.env for cleanup_test_resources.sh.
# Costs on a real account: four small file systems while they exist.
###############################################################################
set -uo pipefail

REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-us-east-1}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE="${SCRIPT_DIR}/resources.env"
P=ssv2-pg
AD_ID="${PG_FSX_AD_ID:-d-1234567890}"

fsx() { aws fsx "$@" --region "$REGION"; }
save() { [ -n "$2" ] || { echo "no value for $1"; return 1; }; echo "$1=$2" >>"$STATE"; echo "  $1=$2"; }
seed() {
    local rule=$1; shift
    echo "== $rule"
    ( set -e; "$@" )
    local rc=$?
    [ "$rc" = 0 ] || echo "SKIP $rule: rc=$rc (unsupported API or seed error above)"
    return 0
}

echo "=== FSx simulation resources in $REGION"
: >"$STATE"
VPC=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
read -r SUB1 SUB2 < <(aws ec2 describe-subnets --region "$REGION" --filters "Name=vpc-id,Values=$VPC" \
    --query 'sort_by(Subnets,&AvailabilityZone)[0:2].SubnetId' --output text)

fs() {  # fs <name> <args...>
    local name=$1; shift
    save FILE_SYSTEM "$(fsx create-file-system --tags "Key=Name,Value=$name" "$@" \
        --query FileSystem.FileSystemId --output text)"
}

seed_openzfs() {
    fs "$P-bad-openzfs" --file-system-type OPENZFS --storage-capacity 64 --subnet-ids "$SUB1" \
        --open-zfs-configuration DeploymentType=SINGLE_AZ_1,ThroughputCapacity=64,CopyTagsToBackups=false,CopyTagsToVolumes=false
    fs "$P-good-openzfs" --file-system-type OPENZFS --storage-capacity 64 --subnet-ids "$SUB1" \
        --open-zfs-configuration DeploymentType=SINGLE_AZ_1,ThroughputCapacity=64,CopyTagsToBackups=true,CopyTagsToVolumes=true
}

seed_windows() {
    fs "$P-bad-windows" --file-system-type WINDOWS --storage-capacity 32 --subnet-ids "$SUB1" \
        --windows-configuration "DeploymentType=SINGLE_AZ_2,ThroughputCapacity=32,ActiveDirectoryId=$AD_ID,CopyTagsToBackups=true"
    fs "$P-good-windows" --file-system-type WINDOWS --storage-capacity 32 --subnet-ids "$SUB1" "$SUB2" \
        --windows-configuration "DeploymentType=MULTI_AZ_1,ThroughputCapacity=32,PreferredSubnetId=$SUB1,ActiveDirectoryId=$AD_ID,CopyTagsToBackups=true"
}

seed "fsxCopyTagsToBackupsDisabled/fsxCopyTagsToVolumesDisabled" seed_openzfs
seed fsxWindowsSingleAz seed_windows
echo "=== FSx simulation resources done (IDs in $STATE; remove with cleanup_test_resources.sh)"
exit 0
