#!/usr/bin/env bash
# Personal Sentinel lab. Run in Azure Cloud Shell (Bash).
# Creates and removes one temporary inbound rule. The rule denies TCP 3389
# from a documentation-only address, so this test does not open RDP.
set -u

SUB="<subscription-id>"
RG="rg-sentinel-lab"
NSG="vm-win-lab-nsg"
RULE="lab-temp-rdp-test"

stamp() { TZ=America/Chicago date '+%Y-%m-%d %H:%M:%S %Z'; }

before=$(az network nsg rule list --subscription "$SUB" -g "$RG" --nsg-name "$NSG" \
  --query '[].{name:name,priority:priority}' -o tsv) || {
  echo "Could not read the NSG. No changes were made."
  exit 1
}

if printf '%s\n' "$before" | awk -F'\t' -v r="$RULE" '$1 == r {found=1} END {exit !found}'; then
  echo "Rule $RULE already exists. No changes were made."
  exit 1
fi

priority=""
for p in $(seq 4096 -1 100); do
  if ! printf '%s\n' "$before" | awk -F'\t' -v p="$p" '$2 == p {found=1} END {exit !found}'; then
    priority=$p
    break
  fi
done
if [ -z "$priority" ]; then
  echo "No unused priority found. No changes were made."
  exit 1
fi

cleanup() {
  local status=$?
  trap - EXIT
  echo "$(stamp) | Removing temporary rule $RULE"
  local attempt
  for attempt in 1 2 3; do
    az network nsg rule delete --subscription "$SUB" -g "$RG" --nsg-name "$NSG" -n "$RULE" -o none || true
    local remaining
    if remaining=$(az network nsg rule list --subscription "$SUB" -g "$RG" --nsg-name "$NSG" --query '[].name' -o tsv); then
      if ! printf '%s\n' "$remaining" | grep -Fxq "$RULE"; then
        echo "$(stamp) | Verified: $RULE is absent"
        exit "$status"
      fi
    fi
    sleep 5
  done
  echo "$(stamp) | ERROR: could not verify removal of $RULE. Check $NSG immediately."
  exit 1
}

echo "$(stamp) | Creating temporary rule $RULE with priority $priority"
trap cleanup EXIT
trap 'exit 130' INT TERM

az network nsg rule create --subscription "$SUB" -g "$RG" --nsg-name "$NSG" -n "$RULE" \
  --priority "$priority" \
  --direction Inbound --access Deny --protocol Tcp \
  --source-address-prefixes 192.0.2.1/32 --source-port-ranges '*' \
  --destination-address-prefixes '*' --destination-port-ranges 3389 \
  --description "Temporary Sentinel lab rule" -o none
created=$?
if [ "$created" -eq 0 ]; then
  echo "$(stamp) | Created temporary rule $RULE"
else
  echo "$(stamp) | Creation of $RULE failed"
fi
exit "$created"
