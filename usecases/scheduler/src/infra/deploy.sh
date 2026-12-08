#!/bin/bash
set -e

# True if $1 equals one whitespace-separated word of $2, compared as plain text.
# A regex or grep pattern match let "us-east-1.*" or "e.2" pass as valid.
in_word_list() {
    local word
    while IFS= read -r word; do
        if [ -n "$word" ] && [ "$word" = "$1" ]; then return 0; fi
    done < <(printf '%s\n' "$2" | tr -s '[:space:]' '\n')
    return 1
}

# deploy.sh lives in usecases/scheduler/src/infra; the repo root is four levels up
ARGUPARSER="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)/utils/ArguParser.py"

# Print the screener's valid service names, one per line, from the --services
# default in utils/ArguParser.py (read from the repo so it cannot drift)
screener_services() {
    python3 -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("ssv2_arguparser", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print("\n".join(mod.ArguParser.CLI_ARGUMENT_RULES["services"]["default"].split(",")))
' "$ARGUPARSER"
}

# Function to validate AWS services
validate_services() {
    # Return true if SERVICES is an empty string
    if [ -z "$SERVICES" ]; then
        echo "No services specified. Proceeding with empty service list."
        return 0
    fi

    # The screener's own list (--services default), not Service Quotas codes:
    # those differ for cognito, emr, efs, eventbridge, stepfunctions and more.
    local valid_services
    if ! valid_services=$(screener_services); then
        echo "Could not read the screener service list from $ARGUPARSER"
        return 1
    fi
    local invalid_services=()

    IFS=',' read -ra service_array <<< "$SERVICES"
    for service in "${service_array[@]}"; do
        if ! in_word_list "$service" "$valid_services"; then
            invalid_services+=("$service")
        fi
    done

    if [ ${#invalid_services[@]} -eq 0 ]; then
        echo "All specified services are valid."
        return 0
    else
        echo "The following services are invalid: ${invalid_services[*]}"
        return 1
    fi
}

# Function to validate AWS regions
validate_regions() {

    # Return true if REGIONS is "ALL"
    if [ "$REGIONS" = "ALL" ] || [ -z "$REGIONS" ]; then
        echo "All regions selected."
        return 0
    fi

    local valid_regions
    if ! valid_regions=$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); then
        echo "Could not list regions (aws ec2 describe-regions failed, see the error above)"
        return 1
    fi
    local invalid_regions=()

    IFS=',' read -ra regions <<< "$REGIONS"
    for region in "${regions[@]}"; do
        if ! in_word_list "$region" "$valid_regions"; then
            invalid_regions+=("$region")
        fi
    done

    if [ ${#invalid_regions[@]} -eq 0 ]; then
        echo "Regions are valid."
        return 0
    else
        echo "The following regions are invalid: ${invalid_regions[*]}"
        return 1
    fi
}

# Function to validate EMAIL_LIST (empty is allowed: no email subscriptions)
validate_emails() {
    local email_regex='^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$'
    local invalid_emails=() emails=() email
    IFS=',' read -ra emails <<< "$EMAIL_LIST"
    for email in "${emails[@]}"; do
        if [[ ! $email =~ $email_regex ]]; then
            invalid_emails+=("$email")
        fi
    done

    if [ ${#invalid_emails[@]} -eq 0 ]; then
        return 0
    else
        echo "The following emails are invalid: ${invalid_emails[*]}"
        return 1
    fi
}

# Function to validate cron expression
validate_cron() {
    local cron_regex='^cron\(([0-9*/,-]+) ([0-9*/,-]+) ([0-9*/,-]+|[?]) ([0-9*/,-]+|\*) ([0-9*/,-]+|[?]) ([0-9*/,-]+|\*)\)$'
    
    if [[ ! $FREQUENCY =~ $cron_regex ]]; then
        echo "Invalid cron expression format: $FREQUENCY"
        return 1
    else
        echo "Cron expressiom is valid"
        return 0
    fi
}

# Trim spaces around each comma-separated entry, drop empty entries and repeats
# (a DynamoDB string set refuses duplicates), keep first-seen order:
# "us-east-1, ap-southeast-1,us-east-1," -> "us-east-1,ap-southeast-1"
normalize_list() {
    local items=() out=() item seen dup
    IFS=',' read -ra items <<< "$1"
    for item in "${items[@]}"; do
        item="${item#"${item%%[![:space:]]*}"}"
        item="${item%"${item##*[![:space:]]}"}"
        [ -n "$item" ] || continue
        # Linear scan, not `declare -A`: macOS ships bash 3.2
        dup=0
        for seen in "${out[@]}"; do
            if [ "$seen" = "$item" ]; then dup=1; break; fi
        done
        if [ "$dup" = 0 ]; then out+=("$item"); fi
    done
    local IFS=','
    echo "${out[*]}"
}

# Validate environment variables
if [ -z "${SERVICES+x}" ] || [ -z "${REGIONS+x}" ] || [ -z "${FREQUENCY+x}" ]; then
    echo "Error: SERVICES, REGIONS, and FREQUENCY environment variables must be set (can be empty, but must be set)."
    exit 1
fi

# NAT mode reminder. The cost is confirmed at cdk synth/deploy, which creates the NAT
# gateway before this script runs (SSV2_CONFIRM_NAT_COST=yes or -c confirmNatCost=true).
# Read like the stack does (trimmed, any case). Prices: us-east-1, 30-day month, see README "Costs".
NETWORK_MODE=$(printf '%s' "${SSV2_NETWORK:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
if [ "$NETWORK_MODE" = "nat" ]; then
    echo "Reminder: NAT mode (SSV2_NETWORK=nat) costs about \$36/month in us-east-1:"
    echo "  NAT gateway about \$32/month, its public IPv4 address about \$3.60/month,"
    echo "  plus \$0.045 per GB the NAT gateway processes (S3 traffic skips it)."
    echo "  This runs 24/7, not only during scans. Other regions can cost more."
    echo "  It bills from cdk deploy on. To stop it, unset SSV2_NETWORK and run cdk deploy again."
fi

SERVICES=$(normalize_list "$SERVICES")
REGIONS=$(normalize_list "$REGIONS")
EMAIL_LIST=$(normalize_list "${EMAIL_LIST:-}")

# Validate services
if ! validate_services "$SERVICES"; then
    echo "Please enter valid service(s) or leave empty"
    exit 1
fi

# Validate regions
if ! validate_regions "$REGIONS"; then
    echo "Please enter valid region(s)"
    exit 1
fi

# Validate emails
if ! validate_emails; then
    echo "Please enter valid email(s) in EMAIL_LIST, comma separated"
    exit 1
fi

# Validate cron expression
if ! validate_cron "$FREQUENCY"; then
    echo "Please enter a valid cron expression"
    exit 1
fi

# Get the DynamoDB table name from the stack outputs
TABLE_NAME=$(aws cloudformation describe-stacks --stack-name ServiceScreenerAutomationStack --query "Stacks[0].Outputs[?OutputKey=='DynamoDBTableName'].OutputValue" --output text)

if [ -z "$TABLE_NAME" ]; then
    echo "Failed to retrieve DynamoDB table name from stack outputs"
    exit 1
fi

echo "DynamoDB table name: $TABLE_NAME"

# Insert initial item into DynamoDB
echo "Inserting initial item into DynamoDB..."
# Build the item with json.dumps so a quote or backslash in a value cannot break
# the JSON. An empty list is stored as [""], which configUpdater reads as "all".
ITEM=$(python3 -c '
import json, sys
name, services, regions, emails, frequency, cross = sys.argv[1:7]
print(json.dumps({
    "name": {"S": name},
    "services": {"SS": services.split(",")},
    "regions": {"SS": regions.split(",")},
    "emails": {"SS": emails.split(",")},
    "frequency": {"S": frequency},
    "crossAccounts": {"S": cross},
}))
' "${NAME:-}" "$SERVICES" "$REGIONS" "$EMAIL_LIST" "$FREQUENCY" "${CROSSACCOUNTS:-}")

aws dynamodb put-item \
    --table-name "$TABLE_NAME" \
    --item "$ITEM"

echo "Initial item inserted successfully"
