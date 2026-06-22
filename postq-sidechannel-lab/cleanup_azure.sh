#!/usr/bin/env bash
#
# cleanup_azure.sh — delete everything deploy_azure.sh created.
#
# All lab resources live in a single resource group, so removing that group
# removes the Container App, environment, registry, and image in one shot.
#
set -euo pipefail

RESOURCE_GROUP="${RESOURCE_GROUP:-rg-postq-sidechannel-lab}"

if ! command -v az >/dev/null 2>&1; then
  echo "ERROR: Azure CLI ('az') is not installed." >&2
  exit 1
fi
if ! az account show >/dev/null 2>&1; then
  echo "ERROR: not logged in to Azure. Run 'az login' first." >&2
  exit 1
fi

echo "==> Deleting resource group '${RESOURCE_GROUP}' (async, no wait)..."
az group delete --name "${RESOURCE_GROUP}" --yes --no-wait

echo "==> Delete requested. It may take a few minutes to finish."
echo "    Check status: az group show --name ${RESOURCE_GROUP}"
