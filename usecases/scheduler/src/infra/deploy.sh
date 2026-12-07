#!/bin/bash
set -e

# Function to validate AWS services
validate_services() {
    # Return true if SERVICES is an empty string
    if [ -z "$SERVICES" ]; then
        echo "No services specified. Proceeding with empty service list."
        return 0
    fi

    local valid_services=$(aws service-quotas list-services --query 'Services[].ServiceCode')
    local invalid_services=()

    IFS=',' read -ra service_array <<< "$SERVICES"
    for service in "${service_array[@]}"; do
        service=$(echo $service | xargs)
        if ! echo "$valid_services" | grep -qw "$service"; then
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

    local valid_regions=$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)
    local invalid_regions=()

    IFS=',' read -ra regions <<< "$REGIONS"
    for region in "${regions[@]}"; do
        region=$(echo $region | xargs)
        if [[ ! $valid_regions =~ (^|[[:space:]])$region($|[[:space:]]) ]]; then
            invalid_regions+=($region)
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

# Trim spaces around each comma-separated entry and drop empty entries:
# "us-east-1, ap-southeast-1," -> "us-east-1,ap-southeast-1"
normalize_list() {
    local items=() out=() item
    IFS=',' read -ra items <<< "$1"
    for item in "${items[@]}"; do
        item="${item#"${item%%[![:space:]]*}"}"
        item="${item%"${item##*[![:space:]]}"}"
        if [ -n "$item" ]; then out+=("$item"); fi
    done
    local IFS=','
    echo "${out[*]}"
}

# Validate environment variables
if [ -z "${SERVICES+x}" ] || [ -z "${REGIONS+x}" ] || [ -z "${FREQUENCY+x}" ]; then
    echo "Error: SERVICES, REGIONS, and FREQUENCY environment variables must be set (can be empty, but must be set)."
    exit 1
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
aws dynamodb put-item \
    --table-name $TABLE_NAME \
    --item '{
    "name": {"S": "'"$NAME"'"},
    "services": {"SS": ["'"$(echo $SERVICES | sed "s/,/\",\"/g")"'"]},
    "regions": {"SS": ["'"$(echo $REGIONS | sed "s/,/\",\"/g")"'"]},
    "emails": {"SS": ["'"$(echo $EMAIL_LIST | sed "s/,/\",\"/g")"'"]},
    "frequency": {"S": "'"$FREQUENCY"'"},
    "crossAccounts": {"S": "'"$(echo "$CROSSACCOUNTS" | sed 's/"/\\"/g')"'"}
  }'

echo "Initial item inserted successfully"
