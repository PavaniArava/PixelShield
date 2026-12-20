# Pixel Shield — Cloud-Based Automated Image Moderation Pipeline

**Pixel Shield** is a cloud-native, automated image content moderation web application built with **Python Flask**, **Boto3**, **Amazon Rekognition**, **Amazon DynamoDB**, **Amazon SNS**, **AWS IAM**, and **Amazon EC2**.

It automatically inspects uploaded images for unsafe or policy-violating content (such as explicit nudity, violence, weapons, hate symbols, drugs, or disturbing imagery), classifies each image (`APPROVED`, `FLAGGED`, or `REJECTED`), logs full audit records to **DynamoDB**, and sends real-time moderation alerts through **Amazon SNS**.

---

## 1. Project Architecture & Data Flow

```text
  [ User Browser (HTML/CSS/JS) ]
                │
                ▼  POST /api/moderate (multipart image)
  [ Amazon EC2 + Gunicorn + Flask (app.py) ]
        │               │                │
        │ (IAM Role)    │                │
        ▼               ▼                ▼
[ Amazon Rekognition ]  [ Amazon DynamoDB ]  [ Amazon SNS ]
  DetectModerationLabels  - ModerationLogs     Publish Alert
  (Confidence Scores)     - ModerationPolicies (Email / Webhook)
                          - AlertHistory
```

### Pipeline Execution Steps
1. **Image Ingestion (`POST /api/moderate`)**: The Flask backend validates the uploaded image (`PNG`, `JPG`, `JPEG`, `WEBP`, `BMP`) and normalizes oversized/WEBP images in memory with Pillow if needed.
2. **AI Content Detection (Amazon Rekognition)**: Boto3 calls `rekognition.detect_moderation_labels()` with the configured `MinConfidence` threshold.
3. **Policy Evaluation (Amazon DynamoDB)**: Active thresholds (`flag_threshold`, `reject_threshold`, `blocked_categories`) are fetched from `PixelShield_ModerationPolicies` to classify the image as `APPROVED`, `FLAGGED`, or `REJECTED`.
4. **Audit Persistence (Amazon DynamoDB)**: Complete scan metadata (SHA-256 hash, confidence scores, detected labels, latency, uploader ID, timestamp) is saved to `PixelShield_ModerationLogs`.
5. **Real-Time Notification (Amazon SNS)**: When an image is `FLAGGED` or `REJECTED`, `app.py` publishes a structured JSON alert to `SNS_TOPIC_ARN` and records the delivery event in `PixelShield_AlertHistory`.

---

## 2. Folder Structure

All HTML files live inside `templates/` with CSS and JavaScript embedded directly inside each HTML file (no `static/` folder is used). All Python backend logic lives in `app.py`.

```text
pixel shield/
├── app.py                   # Complete Flask backend & Boto3 AWS integrations
├── requirements.txt         # Python dependencies
├── .env.example             # Environment variables template
├── iam_policy.json          # Least-privilege AWS IAM policy document
├── README.md                # Complete project documentation
└── templates/
    ├── index.html           # Moderation Studio (upload, live scan, trace)
    ├── dashboard.html       # Audit Logs, Policy Editor & SNS Alert Center
    └── architecture.html    # AWS Architecture, DynamoDB Schema & Live Diagnostics
```

---

## 3. DynamoDB Database Design

Pixel Shield uses **3 dedicated DynamoDB tables**, all connected inside `app.py` via `boto3.resource("dynamodb")`.

### Table 1: `PixelShield_ModerationLogs`
Stores every moderated image scan result and human reviewer overrides.

| Key / Attribute | Type | Role | Description |
| :--- | :--- | :--- | :--- |
| `image_id` | String (`S`) | **Partition Key** | Unique UUID for each scan (e.g., `img_a1b2c3d4e5`) |
| `filename` | String (`S`) | Attribute | Sanitized original uploaded filename |
| `file_size_bytes` | Number (`N`) | Attribute | File size in bytes |
| `content_type` | String (`S`) | Attribute | MIME type (`image/jpeg`, `image/png`) |
| `image_sha256` | String (`S`) | Attribute | SHA-256 fingerprint for deduplication/audit |
| `uploader_id` | String (`S`) | Attribute | Client or user identifier |
| `moderation_status` | String (`S`) | Attribute | `APPROVED`, `FLAGGED`, or `REJECTED` |
| `max_confidence` | Number (`N`) | Attribute | Highest unsafe label confidence (0–100) |
| `min_confidence_threshold` | Number (`N`) | Attribute | Minimum confidence threshold used during scan |
| `detected_labels` | List (`L`) | Attribute | List of `{name, parent_name, confidence}` maps |
| `sns_alert_sent` | Boolean (`BOOL`) | Attribute | Whether an SNS alert was dispatched |
| `sns_message_id` | String (`S`) | Attribute | SNS `MessageId` or `"NONE"` |
| `processing_time_ms` | Number (`N`) | Attribute | Total pipeline execution duration in ms |
| `reviewed_by` | String (`S`) | Attribute | `"AUTOMATED"` or reviewer name |
| `created_at` | String (`S`) | Attribute | ISO-8601 UTC timestamp |

### Table 2: `PixelShield_ModerationPolicies`
Stores configurable moderation rules and confidence thresholds.

| Key / Attribute | Type | Role | Description |
| :--- | :--- | :--- | :--- |
| `policy_id` | String (`S`) | **Partition Key** | Policy identifier (primary active record: `default-policy`) |
| `policy_name` | String (`S`) | Attribute | Human-readable policy name |
| `min_confidence` | Number (`N`) | Attribute | Minimum confidence sent to Rekognition |
| `flag_threshold` | Number (`N`) | Attribute | Confidence threshold to mark `FLAGGED` |
| `reject_threshold` | Number (`N`) | Attribute | Confidence threshold to auto-mark `REJECTED` |
| `blocked_categories` | List (`L`) | Attribute | Enabled Rekognition moderation parent categories |
| `sns_alerts_enabled` | Boolean (`BOOL`) | Attribute | Toggle for SNS notifications |
| `updated_at` | String (`S`) | Attribute | ISO-8601 UTC timestamp |

### Table 3: `PixelShield_AlertHistory`
Logs every Amazon SNS notification dispatch triggered by flagged or rejected images.

| Key / Attribute | Type | Role | Description |
| :--- | :--- | :--- | :--- |
| `alert_id` | String (`S`) | **Partition Key** | Unique alert UUID (e.g., `alt_9f8e7d6c5b`) |
| `image_id` | String (`S`) | Attribute | Foreign reference to `PixelShield_ModerationLogs` |
| `filename` | String (`S`) | Attribute | Filename of the flagged/rejected image |
| `moderation_status` | String (`S`) | Attribute | `FLAGGED` or `REJECTED` |
| `sns_topic_arn` | String (`S`) | Attribute | Target Amazon SNS Topic ARN |
| `sns_message_id` | String (`S`) | Attribute | Returned AWS SNS `MessageId` |
| `delivery_status` | String (`S`) | Attribute | `SENT`, `FAILED`, `SKIPPED`, or `SIMULATED` |
| `summary` | String (`S`) | Attribute | Human-readable alert summary |
| `created_at` | String (`S`) | Attribute | ISO-8601 UTC timestamp |

---

## 4. Manual DynamoDB Table Creation in AWS Console

Follow these steps in the **AWS Management Console** to create all 3 tables:

1. Log in to the **AWS Management Console** and open **DynamoDB**.
2. In the top-right navigation bar, select your target region (for example, `us-east-1`, matching `AWS_REGION` in `.env`).
3. Click **Tables** in the left sidebar, then click **Create table**.
4. **Create Table 1 (`PixelShield_ModerationLogs`)**:
   - **Table name**: `PixelShield_ModerationLogs`
   - **Partition key**: `image_id` | Type: `String`
   - **Sort key**: *(leave blank)*
   - **Table settings**: Choose **Customize settings** → **Capacity mode: On-demand** (ideal for unpredictable traffic and low-cost testing).
   - Click **Create table**.
5. **Create Table 2 (`PixelShield_ModerationPolicies`)**:
   - Click **Create table**.
   - **Table name**: `PixelShield_ModerationPolicies`
   - **Partition key**: `policy_id` | Type: `String`
   - Select **On-demand** capacity and click **Create table**.
   - *(Note: `app.py` automatically seeds `default-policy` on first run.)*
6. **Create Table 3 (`PixelShield_AlertHistory`)**:
   - Click **Create table**.
   - **Table name**: `PixelShield_AlertHistory`
   - **Partition key**: `alert_id` | Type: `String`
   - Select **On-demand** capacity and click **Create table**.

---

## 5. AWS IAM & Amazon SNS Setup Guide

### A. Amazon SNS Setup
1. Open **Amazon SNS** in the AWS Console (same region as DynamoDB).
2. Click **Topics → Create topic**.
3. Select **Standard**, name it `PixelShield-ModerationAlerts`, and click **Create topic**.
4. Copy the generated **ARN** (e.g., `arn:aws:sns:us-east-1:123456789012:PixelShield-ModerationAlerts`) into your `.env` file as `SNS_TOPIC_ARN`.
5. *(Optional)* Click **Create subscription** → Protocol: **Email** → enter your moderator email → confirm via the link sent to your inbox (you can also subscribe directly from the **Audit Dashboard** web UI!).

### B. AWS IAM Policy & Role Setup
Use the included [`iam_policy.json`](iam_policy.json) for least-privilege permissions covering:
- `rekognition:DetectModerationLabels`, `rekognition:ListCollections`
- `dynamodb:PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `Scan`, `Query`, `DescribeTable` on the 3 Pixel Shield tables
- `sns:Publish`, `Subscribe`, `ListSubscriptionsByTopic`, `GetTopicAttributes` on `PixelShield-ModerationAlerts`
- `sts:GetCallerIdentity` for live IAM diagnostics

**For Local Development**:
1. In **AWS IAM → Policies → Create policy**, paste `iam_policy.json` and name it `PixelShieldPipelinePolicy`.
2. Attach it to an IAM User, generate Access Keys, and configure `aws configure` (or set `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` in `.env`).

**For Amazon EC2 Production (Recommended — No Access Keys Needed)**:
1. In **AWS IAM → Roles → Create role**, choose **AWS service → EC2**.
2. Attach `PixelShieldPipelinePolicy` and name the role `PixelShieldEC2Role`.
3. Attach `PixelShieldEC2Role` to your EC2 instance. Boto3 will automatically fetch temporary credentials securely via EC2 Instance Metadata (IMDSv2).

---

## 6. Local Setup & Running

### Prerequisites
- Python 3.9+
- `pip`

### Installation
```bash
# 1. Create and activate a virtual environment
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# Linux / macOS:
source venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create .env from template
cp .env.example .env
# Edit .env with your AWS_REGION, SNS_TOPIC_ARN, and credentials (or set DEMO_MODE=true)

# 4. Run Flask development server
python app.py
```

Open `http://localhost:5000` in your browser.

> **Testing without AWS Credentials (Demo Mode)**:
> Set `DEMO_MODE=true` in `.env` OR toggle **Local Demo Simulation Mode** on the Moderation Studio page. Use filenames containing hints like `nsfw_test.jpg` (triggers `REJECTED`) or `weapon_flag.png` (triggers `FLAGGED`) to test the full UI, policy evaluation, and alert trace locally.

---

## 7. Deploying to Amazon EC2

1. **Launch an EC2 Instance**:
   - AMI: **Ubuntu Server 22.04 LTS** or **Amazon Linux 2023** (`t3.micro` or `t3.small`).
   - **IAM instance profile**: Select `PixelShieldEC2Role`.
   - **Security Group Inbound Rules**:
     - `SSH (22)` from your IP
     - `HTTP (80)` from `0.0.0.0/0` (or `Custom TCP 5000` for direct testing)

2. **Install Project on EC2**:
   ```bash
   sudo apt update && sudo apt install -y python3-pip python3-venv nginx
   git clone https://github.com/PavaniArava/pixel-shield.git pixel-shield
   cd pixel-shield
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env
   # Edit .env: set AWS_REGION and SNS_TOPIC_ARN (leave AWS keys unset since IAM Role is attached)
   ```

3. **Run with Gunicorn & Systemd**:
   Create `/etc/systemd/system/pixelshield.service`:
   ```ini
   [Unit]
   Description=Pixel Shield Gunicorn Service
   After=network.target

   [Service]
   User=ubuntu
   WorkingDirectory=/home/ubuntu/pixel-shield
   EnvironmentFile=/home/ubuntu/pixel-shield/.env
   ExecStart=/home/ubuntu/pixel-shield/venv/bin/gunicorn --workers 3 --bind 0.0.0.0:5000 app:app
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```
   Enable and start the service:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now pixelshield
   ```

4. **Verify EC2 Health Check**:
   ```bash
   curl http://localhost:5000/health
   ```

---

## 8. API Endpoints Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Moderation Studio web page |
| `GET` | `/dashboard` | Audit Dashboard, Policy Editor & SNS Alert Center |
| `GET` | `/architecture` | AWS Architecture, DynamoDB Design & Diagnostics |
| `GET` | `/health` | EC2 / Load Balancer health check |
| `GET` | `/api/aws-status` | Live status check for IAM/STS, Rekognition, DynamoDB, SNS, EC2 |
| `POST` | `/api/moderate` | Upload image and run full Rekognition → Policy → DynamoDB → SNS pipeline |
| `GET` | `/api/logs` | List moderation logs and KPI summary (`?status=&q=`) |
| `PATCH` | `/api/logs/<image_id>` | Human moderator override of `moderation_status` |
| `DELETE` | `/api/logs/<image_id>` | Delete a moderation record from DynamoDB |
| `GET` / `PUT` | `/api/policy` | Read or update active moderation policy in DynamoDB |
| `GET` | `/api/alerts` | Fetch SNS alert history and active topic subscriptions |
| `POST` | `/api/sns/subscribe` | Subscribe an email address to the SNS moderation alert topic |
| `POST` | `/api/sns/test` | Publish a test alert to the configured Amazon SNS topic |
