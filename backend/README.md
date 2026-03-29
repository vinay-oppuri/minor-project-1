## Cloud Workload Anomaly Detection Backend

Production-focused backend for real-time cloud telemetry anomaly detection (AWS/Azure/GCP).

### Detection Vectors

1. `identity` (Isolation-Forest style):
- Impossible travel
- Credential hopping (new IP/user-agent/access key combinations)

2. `resource` (VAE + spike mismatch):
- CPU/RAM/IO/network egress deviations
- Spike-without-request-volume correlation failures

3. `sequence` (Transformer + chain rules):
- Broken microservice call chains
- Destructive actions without auth/assume-role context

### Guardrails

- Noise suppression for CI/CD accounts, health checks, maintenance windows
- Voting correlation: alert escalates only when at least two vectors trigger
- Feedback loop: repeated false positives reduce confidence

### Optimized Backend Structure

```text
backend/
  app/
    api/
      server.py
    cli/
      app.py
    engine/
      schemas.py
      ingestion.py
      parsers.py
      features.py
      suppressor.py
      feedback.py
      correlation.py
      service.py
      detectors/
        identity.py
        resource_vae.py
        sequence_transformer.py
    main.py
  data/
    raw_logs/app/
      cloud_workload_logs.json
      cloud_workload_large_normal.json
      cloud_workload_large_anomaly.json
      demo_cloud_normal.json
      demo_cloud_anomaly.json
      demo_anomaly_types/
```

Legacy HDFS parser/model/training code has been removed from runtime flow.

### API

- `GET /health`
- `POST /detect` (logs + metrics)
- `POST /detect/file`
- `POST /ingest/logs`
- `POST /ingest/metrics`
- `POST /feedback/false-positive`
- Legacy compatibility:
  - `POST /analyze`
  - `POST /analyze/file`

### Run

```bash
uv sync
uv run anomaly-api
```

### CLI

```bash
uv run anomaly-detector detect --input data/raw_logs/app/demo_cloud_anomaly.json
uv run anomaly-detector feedback --alert-id alrt-123 --signature user-a:rds:identity,sequence
```
