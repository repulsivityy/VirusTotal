#!/usr/bin/env bash
# Deploy the strictly READ-ONLY Dark Web Persona Tracker dashboard to Google Cloud Run
# with built-in IAP and co-located Firestore Native Mode.
#
# Configuration is loaded automatically from .env in this directory (copy .env.example to .env).
# Environment variables passed on the command line override values from .env.
#
# Usage:
#   ./deploy.sh                  # Deploy Cloud Run service (assumes project/DB/SA provisioned)
#   ./deploy.sh --bootstrap      # First-time setup: enable APIs, create Firestore DB & SAs, deploy + bind IAP

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Preserve explicit caller-supplied overrides before sourcing .env
CLI_GCP_PROJECT_ID="${GCP_PROJECT_ID:-}"
CLI_GCP_REGION="${GCP_REGION:-}"
CLI_FIRESTORE_DATABASE="${FIRESTORE_DATABASE:-${FIRESTORE_DB:-}}"
CLI_SERVICE_NAME="${SERVICE_NAME:-}"
CLI_IAP_MEMBER="${IAP_MEMBER:-}"

ENV_FILE="${SCRIPT_DIR}/.env"
if [[ -f "${ENV_FILE}" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
fi

GCP_PROJECT_ID="${CLI_GCP_PROJECT_ID:-${GCP_PROJECT_ID:-}}"
GCP_REGION="${CLI_GCP_REGION:-${GCP_REGION:-asia-southeast1}}"
FIRESTORE_DATABASE="${CLI_FIRESTORE_DATABASE:-${FIRESTORE_DATABASE:-${FIRESTORE_DB:-dw-persona-tracker}}}"
SERVICE_NAME="${CLI_SERVICE_NAME:-${SERVICE_NAME:-dw-persona-tracker}}"
IAP_MEMBER="${CLI_IAP_MEMBER:-${IAP_MEMBER:-}}"

BOOTSTRAP=false
if [[ "${1:-}" == "--bootstrap" ]]; then
  BOOTSTRAP=true
fi

if [[ -z "${GCP_PROJECT_ID}" || "${GCP_PROJECT_ID}" == "your-gcp-project-id" ]]; then
  echo "ERROR: GCP_PROJECT_ID is not configured." >&2
  echo "Copy .env.example to .env and set GCP_PROJECT_ID (or pass GCP_PROJECT_ID=<id> ./deploy.sh)." >&2
  exit 1
fi

if [[ "${BOOTSTRAP}" == true ]]; then
  if [[ -z "${IAP_MEMBER}" || "${IAP_MEMBER}" == "domain:example.com" ]]; then
    echo "ERROR: IAP_MEMBER is not configured for --bootstrap mode." >&2
    echo "Copy .env.example to .env and set IAP_MEMBER (e.g. domain:<your-org-domain>, group:<team>@<domain>, or user:<analyst>@<domain>)." >&2
    exit 1
  fi
fi

READER_SA_NAME="dw-persona-reader"
WRITER_SA_NAME="dw-persona-writer"
READER_SA_EMAIL="${READER_SA_NAME}@${GCP_PROJECT_ID}.iam.gserviceaccount.com"
WRITER_SA_EMAIL="${WRITER_SA_NAME}@${GCP_PROJECT_ID}.iam.gserviceaccount.com"

echo "=== Dark Web Persona Tracker — Cloud Run Deployment ==="
echo "Project:          ${GCP_PROJECT_ID}"
echo "Region:           ${GCP_REGION}"
echo "Firestore DB:     ${FIRESTORE_DATABASE}"
echo "Service:          ${SERVICE_NAME}"
echo "Reader SA:        ${READER_SA_EMAIL} (roles/datastore.viewer ONLY)"
echo "IAP Access:       ${IAP_MEMBER:-(existing IAM binding preserved)}"
echo "Bootstrap mode:   ${BOOTSTRAP}"
echo "-------------------------------------------------------"

if [[ "${BOOTSTRAP}" == true ]]; then
  echo "[1/4] Enabling required Google Cloud APIs..."
  gcloud services enable \
    run.googleapis.com \
    cloudbuild.googleapis.com \
    artifactregistry.googleapis.com \
    firestore.googleapis.com \
    iap.googleapis.com \
    --project="${GCP_PROJECT_ID}"

  echo "[2/4] Ensuring dedicated Firestore Native database '${FIRESTORE_DATABASE}' exists in ${GCP_REGION}..."
  if ! gcloud firestore databases describe --database="${FIRESTORE_DATABASE}" --project="${GCP_PROJECT_ID}" >/dev/null 2>&1; then
    gcloud firestore databases create \
      --database="${FIRESTORE_DATABASE}" \
      --location="${GCP_REGION}" \
      --type=firestore-native \
      --project="${GCP_PROJECT_ID}"
  else
    echo "Firestore database '${FIRESTORE_DATABASE}' already exists."
  fi

  echo "[3/4] Ensuring least-privilege Reader & Writer service accounts exist..."
  if ! gcloud iam service-accounts describe "${READER_SA_EMAIL}" --project="${GCP_PROJECT_ID}" >/dev/null 2>&1; then
    gcloud iam service-accounts create "${READER_SA_NAME}" \
      --display-name="DW Persona Tracker Read-Only UI" \
      --project="${GCP_PROJECT_ID}"
  fi
  gcloud projects add-iam-policy-binding "${GCP_PROJECT_ID}" \
    --member="serviceAccount:${READER_SA_EMAIL}" \
    --role="roles/datastore.viewer" \
    --quiet >/dev/null

  if ! gcloud iam service-accounts describe "${WRITER_SA_EMAIL}" --project="${GCP_PROJECT_ID}" >/dev/null 2>&1; then
    gcloud iam service-accounts create "${WRITER_SA_NAME}" \
      --display-name="DW Persona Tracker Harness Writer" \
      --project="${GCP_PROJECT_ID}"
  fi
  gcloud projects add-iam-policy-binding "${GCP_PROJECT_ID}" \
    --member="serviceAccount:${WRITER_SA_EMAIL}" \
    --role="roles/datastore.user" \
    --quiet >/dev/null
fi

echo "[4/4] Building & deploying strictly read-only Cloud Run service with built-in IAP..."
gcloud beta run deploy "${SERVICE_NAME}" \
  --source "${SCRIPT_DIR}" \
  --region "${GCP_REGION}" \
  --project "${GCP_PROJECT_ID}" \
  --service-account="${READER_SA_EMAIL}" \
  --no-allow-unauthenticated \
  --iap \
  --set-env-vars="GCP_PROJECT_ID=${GCP_PROJECT_ID},FIRESTORE_DATABASE=${FIRESTORE_DATABASE}" \
  --memory=512Mi \
  --cpu=1 \
  --min-instances=0 \
  --max-instances=3 \
  --timeout=60

if [[ "${BOOTSTRAP}" == true ]]; then
  echo "Binding IAP access (${IAP_MEMBER}) to Cloud Run service '${SERVICE_NAME}'..."
  gcloud beta iap web add-iam-policy-binding \
    --resource-type=cloud-run \
    --service="${SERVICE_NAME}" \
    --region="${GCP_REGION}" \
    --member="${IAP_MEMBER}" \
    --role="roles/iap.httpsResourceAccessor" \
    --project="${GCP_PROJECT_ID}" \
    --quiet
fi

echo "-------------------------------------------------------"
echo "Deployment complete. Zero GTI/Gemini keys mounted in Cloud Run."
