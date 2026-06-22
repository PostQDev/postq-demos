#!/usr/bin/env bash
#
# deploy_azure.sh — deploy postq-sidechannel-lab to Azure Container Apps.
#
# The container image is built in the cloud with `az acr build`, so you do NOT
# need a local Docker daemon. All resources land in a single resource group so
# cleanup is a one-liner (see cleanup_azure.sh).
#
# SAFETY: this only deploys the lab service you own. It does not touch any other
# Azure resource, and the attack only ever targets this lab endpoint.
#
# Override any variable via the environment, e.g.:
#   LOCATION=eastus ACR_NAME=myuniqueacr ./deploy_azure.sh
#
set -euo pipefail

# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------
RESOURCE_GROUP="${RESOURCE_GROUP:-rg-postq-sidechannel-lab}"
LOCATION="${LOCATION:-westus2}"
APP_NAME="${APP_NAME:-postq-sidechannel-lab}"
ENV_NAME="${ENV_NAME:-postq-sidechannel-env}"
IMAGE_NAME="${IMAGE_NAME:-postq-sidechannel-lab}"
IMAGE_TAG="${IMAGE_TAG:-$(date +%Y%m%d%H%M%S)}"
TARGET_PORT="${TARGET_PORT:-8080}"

# ACR names must be globally unique and 5-50 lowercase alphanumerics. Generate a
# reasonably-unique one if the caller did not supply ACR_NAME.
ACR_NAME="${ACR_NAME:-acrpostqsc${RANDOM}${RANDOM}}"
ACR_NAME="$(printf '%s' "$ACR_NAME" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9' | cut -c1-50)"

echo "==> postq-sidechannel-lab :: Azure deploy"
echo "    Resource group : ${RESOURCE_GROUP}"
echo "    Location       : ${LOCATION}"
echo "    ACR            : ${ACR_NAME}"
echo "    Environment    : ${ENV_NAME}"
echo "    Container App  : ${APP_NAME}"
echo "    Image          : ${IMAGE_NAME}:${IMAGE_TAG}"
echo

# ----------------------------------------------------------------------------
# Preflight
# ----------------------------------------------------------------------------
if ! command -v az >/dev/null 2>&1; then
  echo "ERROR: Azure CLI ('az') is not installed. See https://aka.ms/azcli" >&2
  exit 1
fi
if ! az account show >/dev/null 2>&1; then
  echo "ERROR: not logged in to Azure. Run 'az login' first." >&2
  exit 1
fi

echo "==> Ensuring containerapp CLI extension + resource providers are ready..."
az extension add --name containerapp --upgrade --only-show-errors >/dev/null
az provider register --namespace Microsoft.App --wait
az provider register --namespace Microsoft.OperationalInsights --wait
az provider register --namespace Microsoft.ContainerRegistry --wait

# ----------------------------------------------------------------------------
# Resource group
# ----------------------------------------------------------------------------
echo "==> Creating resource group '${RESOURCE_GROUP}' in '${LOCATION}'..."
az group create \
  --name "${RESOURCE_GROUP}" \
  --location "${LOCATION}" \
  --only-show-errors >/dev/null

# ----------------------------------------------------------------------------
# Azure Container Registry + cloud image build (no local Docker required)
# ----------------------------------------------------------------------------
echo "==> Creating Azure Container Registry '${ACR_NAME}'..."
az acr create \
  --resource-group "${RESOURCE_GROUP}" \
  --name "${ACR_NAME}" \
  --sku Basic \
  --admin-enabled true \
  --only-show-errors >/dev/null

echo "==> Building image in the cloud: ${IMAGE_NAME}:${IMAGE_TAG} (this takes a minute or two)..."
az acr build \
  --registry "${ACR_NAME}" \
  --image "${IMAGE_NAME}:${IMAGE_TAG}" \
  --image "${IMAGE_NAME}:latest" \
  .

ACR_LOGIN_SERVER="$(az acr show --name "${ACR_NAME}" --resource-group "${RESOURCE_GROUP}" --query loginServer -o tsv)"
ACR_USERNAME="$(az acr credential show --name "${ACR_NAME}" --query username -o tsv)"
ACR_PASSWORD="$(az acr credential show --name "${ACR_NAME}" --query 'passwords[0].value' -o tsv)"

# ----------------------------------------------------------------------------
# Container Apps environment
# ----------------------------------------------------------------------------
echo "==> Creating Container Apps environment '${ENV_NAME}'..."
az containerapp env create \
  --name "${ENV_NAME}" \
  --resource-group "${RESOURCE_GROUP}" \
  --location "${LOCATION}" \
  --only-show-errors >/dev/null

# ----------------------------------------------------------------------------
# Container App
#
# Pinned to a single replica (min == max == 1). A timing demo must hit the SAME
# process every time; multiple replicas behind the ingress load balancer would
# add noise and could mask/perturb the signal.
# ----------------------------------------------------------------------------
echo "==> Deploying Container App '${APP_NAME}' (external ingress on port ${TARGET_PORT})..."
az containerapp create \
  --name "${APP_NAME}" \
  --resource-group "${RESOURCE_GROUP}" \
  --environment "${ENV_NAME}" \
  --image "${ACR_LOGIN_SERVER}/${IMAGE_NAME}:${IMAGE_TAG}" \
  --registry-server "${ACR_LOGIN_SERVER}" \
  --registry-username "${ACR_USERNAME}" \
  --registry-password "${ACR_PASSWORD}" \
  --target-port "${TARGET_PORT}" \
  --ingress external \
  --min-replicas 1 \
  --max-replicas 1 \
  --cpu 0.5 \
  --memory 1.0Gi \
  --only-show-errors >/dev/null

FQDN="$(az containerapp show --name "${APP_NAME}" --resource-group "${RESOURCE_GROUP}" --query properties.configuration.ingress.fqdn -o tsv)"

echo
echo "==> Deployment complete."
echo "    FQDN     : ${FQDN}"
echo "    Base URL : https://${FQDN}"
echo
echo "Try it:"
echo "    curl https://${FQDN}/"
echo "    curl https://${FQDN}/public-key"
echo "    python attack.py --base-url https://${FQDN} --samples 10"
echo
echo "When finished, tear everything down with:  ./cleanup_azure.sh"
