# Cloud Sentinel Monorepo

This repository contains:

- `backend/`: cloud-native anomaly detection engine (real-time API/control-plane + data-plane telemetry)
- `frontend/`: dashboard UI

## Backend Focus

The backend is streamlined for cloud workloads:

- Stream ingestion abstraction
- Cloud log parsing (CloudTrail, K8s audit, VPC flow style)
- Rolling/seasonal feature extraction
- Multi-vector detection:
  - Identity/IAM: isolation-forest behavior scoring
  - Resource behavior: VAE-based reconstruction + load correlation checks
  - Sequence/logic: transformer call-chain anomaly detection
- Suppression, voting correlation, and feedback loop

## Quick Start

```bash
cd backend
uv sync
uv run anomaly-api
```

Then open:

- `http://127.0.0.1:8000/health`

## Frontend

```bash
cd frontend
npm install
npm run dev
```
