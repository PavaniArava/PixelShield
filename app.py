"""
Pixel Shield — Cloud-Based Automated Image Moderation Pipeline
Backend Application (app.py)

Integrates:
  - Amazon Rekognition : Automated unsafe/inappropriate image content detection
  - Amazon DynamoDB    : Persistent storage for moderation logs, policies, and alert history
  - Amazon SNS         : Real-time email/webhook notifications for flagged or rejected content
  - AWS IAM / STS      : Credential & IAM role identity verification
  - Amazon EC2         : Production WSGI hosting, /health endpoint, and IMDSv2 detection
"""

import hashlib
import io
import json
import logging
import os
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

# Load optional .env file for local development (EC2 can also use environment variables or IAM Role)
try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

# Optional Pillow support to normalize WEBP/BMP uploads into JPEG/PNG bytes for Rekognition
try:
    from PIL import Image

    PILLOW_AVAILABLE = True
except ImportError:
    PILLOW_AVAILABLE = False

# ---------------------------------------------------------------------------
# Application Configuration
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("pixel_shield")

app = Flask(__name__, template_folder="templates")
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "pixel-shield-dev-secret-key")
app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("MAX_IMAGE_SIZE_MB", "10")) * 1024 * 1024

AWS_REGION = os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
DYNAMODB_LOGS_TABLE = os.environ.get("DYNAMODB_LOGS_TABLE", "PixelShield_ModerationLogs")
DYNAMODB_POLICIES_TABLE = os.environ.get("DYNAMODB_POLICIES_TABLE", "PixelShield_ModerationPolicies")
DYNAMODB_ALERTS_TABLE = os.environ.get("DYNAMODB_ALERTS_TABLE", "PixelShield_AlertHistory")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()
DEMO_MODE = os.environ.get("DEMO_MODE", "false").lower() == "true"

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "bmp"}

DEFAULT_POLICY = {
    "policy_id": "default-policy",
    "policy_name": "Standard Content Safety Policy",
    "min_confidence": Decimal("60"),
    "flag_threshold": Decimal("60"),
    "reject_threshold": Decimal("85"),
    "blocked_categories": [
        "Explicit Nudity",
        "Suggestive",
        "Violence",
        "Visually Disturbing",
        "Hate Symbols",
        "Drugs",
        "Tobacco",
        "Alcohol",
        "Gambling",
        "Rude Gestures",
    ],
    "sns_alerts_enabled": True,
    "updated_at": datetime.now(timezone.utc).isoformat(),
}

# In-memory fallback store used ONLY when DEMO_MODE=true or explicit demo simulation is requested
DEMO_STORE = {
    "logs": [],
    "policy": dict(DEFAULT_POLICY),
    "alerts": [],
}


# ---------------------------------------------------------------------------
# AWS Boto3 Client & Resource Initialization
# ---------------------------------------------------------------------------
boto_config = Config(
    region_name=AWS_REGION,
    retries={"max_attempts": 3, "mode": "standard"},
    connect_timeout=5,
    read_timeout=15,
)


def get_aws_session():
    """
    Create a Boto3 session.
    When running on Amazon EC2 with an attached IAM Instance Role, Boto3 automatically
    retrieves temporary credentials from EC2 Instance Metadata (no hardcoded keys needed).
    Locally, Boto3 uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY or ~/.aws/credentials.
    """
    return boto3.Session(region_name=AWS_REGION)


def get_rekognition_client():
    return get_aws_session().client("rekognition", config=boto_config)


def get_dynamodb_resource():
    return get_aws_session().resource("dynamodb", config=boto_config)


def get_dynamodb_client():
    return get_aws_session().client("dynamodb", config=boto_config)


def get_sns_client():
    return get_aws_session().client("sns", config=boto_config)


def get_sts_client():
    return get_aws_session().client("sts", config=boto_config)


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------
def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def decimal_to_native(obj):
    """Recursively convert DynamoDB Decimal values into JSON-serializable int/float."""
    if isinstance(obj, list):
        return [decimal_to_native(item) for item in obj]
    if isinstance(obj, dict):
        return {key: decimal_to_native(val) for key, val in obj.items()}
    if isinstance(obj, Decimal):
        return int(obj) if obj % 1 == 0 else float(obj)
    return obj


def to_decimal(value):
    """Safely convert numeric values into Decimal for DynamoDB storage."""
    return Decimal(str(round(float(value), 2)))


def normalize_image_for_rekognition(image_bytes, filename):
    """
    Amazon Rekognition DetectModerationLabels accepts JPEG and PNG bytes (up to 5 MB).
    If Pillow is installed and the image is WEBP/BMP or exceeds 4.8 MB, convert/resize to JPEG.
    """
    ext = filename.rsplit(".", 1)[1].lower() if "." in filename else "jpg"
    if ext in {"jpg", "jpeg", "png"} and len(image_bytes) <= 4_800_000:
        return image_bytes

    if not PILLOW_AVAILABLE:
        return image_bytes

    with Image.open(io.BytesIO(image_bytes)) as img:
        if img.mode in ("RGBA", "P"):
            img = img.convert("RGB")
        # Resize if overly large for Rekognition direct bytes API (5 MB limit)
        max_dim = 2048
        if max(img.size) > max_dim:
            img.thumbnail((max_dim, max_dim))
        output = io.BytesIO()
        img.save(output, format="JPEG", quality=88)
        return output.getvalue()


def detect_ec2_environment():
    """
    Check whether the app is running inside an Amazon EC2 instance using IMDSv2.
    Uses a very short timeout (0.4s) so local runs never stall.
    """
    try:
        token_req = urllib.request.Request(
            "http://169.254.169.254/latest/api/token",
            method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"},
        )
        with urllib.request.urlopen(token_req, timeout=0.4) as resp:
            token = resp.read().decode("utf-8")

        id_req = urllib.request.Request(
            "http://169.254.169.254/latest/meta-data/instance-id",
            headers={"X-aws-ec2-metadata-token": token},
        )
        with urllib.request.urlopen(id_req, timeout=0.4) as resp:
            instance_id = resp.read().decode("utf-8")

        az_req = urllib.request.Request(
            "http://169.254.169.254/latest/meta-data/placement/availability-zone",
            headers={"X-aws-ec2-metadata-token": token},
        )
        with urllib.request.urlopen(az_req, timeout=0.4) as resp:
            az = resp.read().decode("utf-8")

        return {
            "running_on_ec2": True,
            "instance_id": instance_id,
            "availability_zone": az,
        }
    except Exception:
        return {
            "running_on_ec2": False,
            "instance_id": None,
            "availability_zone": None,
        }


# ---------------------------------------------------------------------------
# Policy & Moderation Evaluation Logic
# ---------------------------------------------------------------------------
def get_active_policy():
    """Fetch the active moderation policy from DynamoDB, falling back to DEFAULT_POLICY."""
    if DEMO_MODE:
        return decimal_to_native(DEMO_STORE["policy"]), "DEMO"

    try:
        dynamodb = get_dynamodb_resource()
        table = dynamodb.Table(DYNAMODB_POLICIES_TABLE)
        response = table.get_item(Key={"policy_id": "default-policy"})
        item = response.get("Item")
        if item:
            return decimal_to_native(item), "DYNAMODB"

        # Seed default policy if the table exists and is empty
        table.put_item(Item=DEFAULT_POLICY)
        return decimal_to_native(DEFAULT_POLICY), "DYNAMODB_SEEDED"
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        logger.warning("Could not fetch policy from DynamoDB (%s). Using defaults.", exc)
        return decimal_to_native(DEMO_STORE["policy"]), "FALLBACK_DEFAULT"


def evaluate_moderation_decision(labels, policy, override_min_conf=None):
    """
    Compare Rekognition ModerationLabels against the active policy thresholds.
    Returns (status, max_confidence, matched_labels).
    """
    flag_threshold = float(override_min_conf if override_min_conf is not None else policy.get("flag_threshold", 60))
    reject_threshold = float(policy.get("reject_threshold", 85))
    if reject_threshold < flag_threshold:
        reject_threshold = min(100.0, flag_threshold + 15.0)

    blocked_categories = set(policy.get("blocked_categories", []))
    matched_labels = []
    max_conf = 0.0

    for lbl in labels:
        name = lbl.get("Name", "Unknown")
        parent = lbl.get("ParentName") or name
        conf = round(float(lbl.get("Confidence", 0.0)), 2)

        category_match = (not blocked_categories) or (name in blocked_categories) or (parent in blocked_categories)
        if category_match and conf >= flag_threshold:
            matched_labels.append(
                {
                    "name": name,
                    "parent_name": parent,
                    "confidence": conf,
                }
            )
            if conf > max_conf:
                max_conf = conf

    matched_labels.sort(key=lambda x: x["confidence"], reverse=True)

    if max_conf >= reject_threshold:
        status = "REJECTED"
    elif matched_labels:
        status = "FLAGGED"
    else:
        status = "APPROVED"

    return status, round(max_conf, 2), matched_labels


def simulate_rekognition_labels(filename, image_bytes):
    """
    Deterministic simulation used ONLY when DEMO_MODE=true or explicit demo scan is requested.
    Allows testing the full UI & pipeline locally before AWS credentials are attached.
    """
    lower = filename.lower()
    if any(word in lower for word in ("explicit", "nsfw", "nude", "reject", "unsafe")):
        return [
            {"Name": "Explicit Nudity", "ParentName": "Explicit Nudity", "Confidence": 94.6},
            {"Name": "Nudity", "ParentName": "Explicit Nudity", "Confidence": 91.2},
        ]
    if any(word in lower for word in ("violence", "weapon", "blood", "gun", "flag")):
        return [
            {"Name": "Weapons", "ParentName": "Violence", "Confidence": 78.4},
            {"Name": "Violence", "ParentName": "Violence", "Confidence": 72.1},
        ]
    if any(word in lower for word in ("alcohol", "beer", "wine", "drink")):
        return [
            {"Name": "Alcoholic Beverages", "ParentName": "Alcohol", "Confidence": 68.5},
        ]
    # Clean image simulation
    return []


# ---------------------------------------------------------------------------
# DynamoDB Persistence Helpers
# ---------------------------------------------------------------------------
def save_moderation_log(record):
    """Persist moderation result into DynamoDB table PixelShield_ModerationLogs."""
    if record.get("mode") == "DEMO":
        DEMO_STORE["logs"].insert(0, decimal_to_native(record))
        return True, "Saved to local Demo Store"

    try:
        dynamodb = get_dynamodb_resource()
        table = dynamodb.Table(DYNAMODB_LOGS_TABLE)

        db_item = {
            "image_id": record["image_id"],
            "filename": record["filename"],
            "file_size_bytes": int(record["file_size_bytes"]),
            "content_type": record["content_type"],
            "image_sha256": record["image_sha256"],
            "uploader_id": record["uploader_id"],
            "moderation_status": record["moderation_status"],
            "max_confidence": to_decimal(record["max_confidence"]),
            "min_confidence_threshold": to_decimal(record["min_confidence_threshold"]),
            "detected_labels": [
                {
                    "name": item["name"],
                    "parent_name": item["parent_name"],
                    "confidence": to_decimal(item["confidence"]),
                }
                for item in record["detected_labels"]
            ],
            "sns_alert_sent": bool(record["sns_alert_sent"]),
            "sns_message_id": record.get("sns_message_id") or "NONE",
            "processing_time_ms": int(record["processing_time_ms"]),
            "reviewed_by": record["reviewed_by"],
            "created_at": record["created_at"],
        }
        table.put_item(Item=db_item)
        return True, f"Saved to DynamoDB ({DYNAMODB_LOGS_TABLE})"
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        logger.error("DynamoDB put_item failed: %s", exc)
        return False, str(exc)


def send_sns_moderation_alert(record, policy):
    """
    Publish an automated alert to Amazon SNS when an image is FLAGGED or REJECTED,
    and log the alert event into DynamoDB table PixelShield_AlertHistory.
    """
    status = record["moderation_status"]
    if status == "APPROVED":
        return False, None, "Not required (image APPROVED)"

    if not policy.get("sns_alerts_enabled", True):
        return False, None, "SNS alerts disabled in active policy"

    alert_id = f"alt_{uuid.uuid4().hex[:10]}"
    labels_text = ", ".join(
        f"{lbl['name']} ({lbl['confidence']}%)" for lbl in record["detected_labels"]
    ) or "None"
    subject = f"[Pixel Shield Alert] Image {status}: {record['filename']}"
    message_payload = {
        "alert_id": alert_id,
        "service": "Pixel Shield Automated Image Moderation",
        "image_id": record["image_id"],
        "filename": record["filename"],
        "uploader_id": record["uploader_id"],
        "moderation_status": status,
        "max_confidence": record["max_confidence"],
        "detected_labels": record["detected_labels"],
        "timestamp": record["created_at"],
        "summary": f"Image '{record['filename']}' was {status} with labels: {labels_text}",
    }

    delivery_status = "SKIPPED"
    sns_message_id = None
    status_detail = "SNS_TOPIC_ARN not configured"

    if record.get("mode") == "DEMO":
        delivery_status = "SIMULATED"
        sns_message_id = f"sim-{uuid.uuid4().hex[:12]}"
        status_detail = "Simulated SNS notification (Demo Mode)"
    elif SNS_TOPIC_ARN:
        try:
            sns = get_sns_client()
            resp = sns.publish(
                TopicArn=SNS_TOPIC_ARN,
                Subject=subject[:100],
                Message=json.dumps(message_payload, indent=2),
                MessageAttributes={
                    "ModerationStatus": {"DataType": "String", "StringValue": status},
                    "ImageId": {"DataType": "String", "StringValue": record["image_id"]},
                },
            )
            sns_message_id = resp.get("MessageId")
            delivery_status = "SENT"
            status_detail = f"Published to SNS ({sns_message_id})"
        except (ClientError, NoCredentialsError, BotoCoreError) as exc:
            logger.error("SNS publish failed: %s", exc)
            delivery_status = "FAILED"
            status_detail = f"SNS error: {exc}"

    alert_item = {
        "alert_id": alert_id,
        "image_id": record["image_id"],
        "filename": record["filename"],
        "moderation_status": status,
        "sns_topic_arn": SNS_TOPIC_ARN or "UNCONFIGURED",
        "sns_message_id": sns_message_id or "NONE",
        "delivery_status": delivery_status,
        "summary": message_payload["summary"],
        "created_at": utc_now_iso(),
    }

    if record.get("mode") == "DEMO":
        DEMO_STORE["alerts"].insert(0, alert_item)
    else:
        try:
            dynamodb = get_dynamodb_resource()
            dynamodb.Table(DYNAMODB_ALERTS_TABLE).put_item(Item=alert_item)
        except (ClientError, NoCredentialsError, BotoCoreError) as exc:
            logger.warning("Could not write alert history to DynamoDB: %s", exc)

    return delivery_status in ("SENT", "SIMULATED"), sns_message_id, status_detail


# ---------------------------------------------------------------------------
# Web Page Routes (All HTML files inside templates/)
# ---------------------------------------------------------------------------
@app.route("/")
def index_page():
    return render_template("index.html", demo_mode=DEMO_MODE, aws_region=AWS_REGION)


@app.route("/dashboard")
def dashboard_page():
    return render_template(
        "dashboard.html",
        demo_mode=DEMO_MODE,
        aws_region=AWS_REGION,
        sns_topic_arn=SNS_TOPIC_ARN,
    )


@app.route("/architecture")
def architecture_page():
    return render_template(
        "architecture.html",
        aws_region=AWS_REGION,
        logs_table=DYNAMODB_LOGS_TABLE,
        policies_table=DYNAMODB_POLICIES_TABLE,
        alerts_table=DYNAMODB_ALERTS_TABLE,
        sns_topic_arn=SNS_TOPIC_ARN,
    )


# ---------------------------------------------------------------------------
# Health Check & AWS Diagnostics API
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health_check():
    """EC2 / Load Balancer health check endpoint."""
    return jsonify(
        {
            "status": "healthy",
            "service": "pixel-shield-moderation-pipeline",
            "region": AWS_REGION,
            "timestamp": utc_now_iso(),
        }
    ), 200


@app.route("/api/aws-status", methods=["GET"])
def aws_status():
    """
    Verify live connectivity across AWS IAM (STS), DynamoDB tables,
    Amazon SNS topic, Amazon Rekognition, and Amazon EC2 metadata.
    """
    status_report = {
        "region": AWS_REGION,
        "demo_mode": DEMO_MODE,
        "ec2": detect_ec2_environment(),
        "iam": {"connected": False, "account_id": None, "arn": None, "error": None},
        "rekognition": {"connected": False, "error": None},
        "dynamodb": {
            "connected": False,
            "tables": {
                DYNAMODB_LOGS_TABLE: {"exists": False, "status": "UNKNOWN"},
                DYNAMODB_POLICIES_TABLE: {"exists": False, "status": "UNKNOWN"},
                DYNAMODB_ALERTS_TABLE: {"exists": False, "status": "UNKNOWN"},
            },
            "error": None,
        },
        "sns": {
            "configured": bool(SNS_TOPIC_ARN),
            "topic_arn": SNS_TOPIC_ARN or None,
            "connected": False,
            "subscription_count": 0,
            "error": None,
        },
    }

    # 1. AWS IAM / STS Identity Verification
    try:
        sts = get_sts_client()
        identity = sts.get_caller_identity()
        status_report["iam"] = {
            "connected": True,
            "account_id": identity.get("Account"),
            "arn": identity.get("Arn"),
            "user_id": identity.get("UserId"),
            "error": None,
        }
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        status_report["iam"]["error"] = str(exc)

    # 2. Amazon Rekognition Readiness
    try:
        rek = get_rekognition_client()
        # list_collections with MaxResults=1 is a lightweight permission/connectivity probe
        rek.list_collections(MaxResults=1)
        status_report["rekognition"]["connected"] = True
    except ClientError as exc:
        # Even AccessDeniedException on list_collections means endpoint + credentials reached Rekognition
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "AccessDeniedException":
            status_report["rekognition"]["connected"] = True
            status_report["rekognition"]["note"] = "Endpoint reachable (DetectModerationLabels permission required)"
        else:
            status_report["rekognition"]["error"] = str(exc)
    except (NoCredentialsError, BotoCoreError) as exc:
        status_report["rekognition"]["error"] = str(exc)

    # 3. Amazon DynamoDB Table Verification
    try:
        ddb_client = get_dynamodb_client()
        any_table_ok = False
        for table_name in status_report["dynamodb"]["tables"]:
            try:
                desc = ddb_client.describe_table(TableName=table_name)
                table_status = desc["Table"]["TableStatus"]
                item_count = desc["Table"].get("ItemCount", 0)
                status_report["dynamodb"]["tables"][table_name] = {
                    "exists": True,
                    "status": table_status,
                    "item_count": item_count,
                }
                any_table_ok = True
            except ClientError as tex:
                err_code = tex.response.get("Error", {}).get("Code", "")
                status_report["dynamodb"]["tables"][table_name] = {
                    "exists": False,
                    "status": "NOT_FOUND" if err_code == "ResourceNotFoundException" else err_code,
                }
        status_report["dynamodb"]["connected"] = any_table_ok
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        status_report["dynamodb"]["error"] = str(exc)

    # 4. Amazon SNS Verification
    if SNS_TOPIC_ARN:
        try:
            sns = get_sns_client()
            attrs = sns.get_topic_attributes(TopicArn=SNS_TOPIC_ARN).get("Attributes", {})
            status_report["sns"]["connected"] = True
            status_report["sns"]["subscription_count"] = int(attrs.get("SubscriptionsConfirmed", 0))
            status_report["sns"]["pending_confirmations"] = int(attrs.get("SubscriptionsPending", 0))
        except (ClientError, NoCredentialsError, BotoCoreError) as exc:
            status_report["sns"]["error"] = str(exc)

    return jsonify(status_report), 200


# ---------------------------------------------------------------------------
# Image Moderation Pipeline API
# ---------------------------------------------------------------------------
@app.route("/api/moderate", methods=["POST"])
def moderate_image():
    """
    Core Automated Image Moderation Pipeline:
      1. Validate uploaded image file
      2. Load active moderation policy from DynamoDB
      3. Run Amazon Rekognition DetectModerationLabels (or Demo Simulator if requested)
      4. Evaluate decision (APPROVED / FLAGGED / REJECTED)
      5. Store audit record in DynamoDB (PixelShield_ModerationLogs)
      6. Dispatch Amazon SNS alert + log to PixelShield_AlertHistory if FLAGGED/REJECTED
    """
    start_time = time.perf_counter()

    if "image" not in request.files:
        return jsonify({"error": "No image file provided under form field 'image'."}), 400

    file = request.files["image"]
    if not file or not file.filename:
        return jsonify({"error": "Empty filename received."}), 400

    filename = secure_filename(file.filename)
    if not allowed_file(filename):
        return jsonify({"error": f"Unsupported file type. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"}), 400

    raw_bytes = file.read()
    if not raw_bytes:
        return jsonify({"error": "Uploaded file is empty."}), 400

    uploader_id = (request.form.get("uploader_id") or "web-client").strip()[:64]
    use_demo = DEMO_MODE or (request.form.get("demo_mode", "false").lower() == "true")

    policy, policy_source = get_active_policy()

    min_conf_input = request.form.get("min_confidence")
    try:
        min_confidence = float(min_conf_input) if min_conf_input else float(policy.get("min_confidence", 60))
        min_confidence = max(10.0, min(99.0, min_confidence))
    except ValueError:
        min_confidence = float(policy.get("min_confidence", 60))

    image_id = f"img_{uuid.uuid4().hex[:10]}"
    image_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    # Step 3: Call Amazon Rekognition (or Demo Simulator)
    mode_used = "AWS_LIVE"
    raw_labels = []

    if use_demo:
        mode_used = "DEMO"
        raw_labels = simulate_rekognition_labels(filename, raw_bytes)
    else:
        try:
            rek_bytes = normalize_image_for_rekognition(raw_bytes, filename)
            rekognition = get_rekognition_client()
            rek_response = rekognition.detect_moderation_labels(
                Image={"Bytes": rek_bytes},
                MinConfidence=min_confidence,
            )
            raw_labels = rek_response.get("ModerationLabels", [])
        except NoCredentialsError:
            return jsonify(
                {
                    "error": "AWS credentials not found. Configure AWS credentials / EC2 IAM Role, or enable Demo Mode to test locally.",
                    "code": "NO_AWS_CREDENTIALS",
                }
            ), 503
        except ClientError as exc:
            err = exc.response.get("Error", {})
            return jsonify(
                {
                    "error": f"AWS Rekognition error ({err.get('Code')}): {err.get('Message')}",
                    "code": err.get("Code"),
                }
            ), 502
        except BotoCoreError as exc:
            return jsonify({"error": f"AWS SDK error: {exc}"}), 502

    # Step 4: Evaluate moderation decision against DynamoDB policy
    decision_status, max_conf, matched_labels = evaluate_moderation_decision(
        raw_labels, policy, override_min_conf=min_confidence
    )

    elapsed_ms = int((time.perf_counter() - start_time) * 1000)

    record = {
        "image_id": image_id,
        "filename": filename,
        "file_size_bytes": len(raw_bytes),
        "content_type": file.mimetype or "application/octet-stream",
        "image_sha256": image_sha256,
        "uploader_id": uploader_id,
        "moderation_status": decision_status,
        "max_confidence": max_conf,
        "min_confidence_threshold": min_confidence,
        "detected_labels": matched_labels,
        "sns_alert_sent": False,
        "sns_message_id": None,
        "processing_time_ms": elapsed_ms,
        "reviewed_by": "AUTOMATED",
        "created_at": utc_now_iso(),
        "policy_source": policy_source,
        "mode": mode_used,
    }

    # Step 5: Trigger Amazon SNS notification if FLAGGED or REJECTED
    alert_sent, sns_msg_id, sns_detail = send_sns_moderation_alert(record, policy)
    record["sns_alert_sent"] = alert_sent
    record["sns_message_id"] = sns_msg_id
    record["sns_detail"] = sns_detail

    # Step 6: Persist moderation log into DynamoDB
    db_saved, db_detail = save_moderation_log(record)
    record["dynamodb_saved"] = db_saved
    record["dynamodb_detail"] = db_detail

    return jsonify(record), 200


# ---------------------------------------------------------------------------
# DynamoDB Moderation Logs & Analytics API
# ---------------------------------------------------------------------------
@app.route("/api/logs", methods=["GET"])
def list_moderation_logs():
    """Fetch moderation history and summary metrics from PixelShield_ModerationLogs."""
    status_filter = request.args.get("status", "ALL").upper()
    search_query = request.args.get("q", "").strip().lower()

    if DEMO_MODE:
        items = list(DEMO_STORE["logs"])
        source = "DEMO"
    else:
        try:
            dynamodb = get_dynamodb_resource()
            table = dynamodb.Table(DYNAMODB_LOGS_TABLE)
            resp = table.scan(Limit=200)
            items = decimal_to_native(resp.get("Items", []))
            source = "DYNAMODB"
        except (ClientError, NoCredentialsError, BotoCoreError) as exc:
            logger.warning("DynamoDB scan failed (%s); returning demo store.", exc)
            items = list(DEMO_STORE["logs"])
            source = "FALLBACK_EMPTY"

    # Sort newest first
    items.sort(key=lambda x: x.get("created_at", ""), reverse=True)

    summary = {
        "total": len(items),
        "approved": sum(1 for i in items if i.get("moderation_status") == "APPROVED"),
        "flagged": sum(1 for i in items if i.get("moderation_status") == "FLAGGED"),
        "rejected": sum(1 for i in items if i.get("moderation_status") == "REJECTED"),
        "alerts_sent": sum(1 for i in items if i.get("sns_alert_sent")),
    }

    if status_filter != "ALL":
        items = [i for i in items if i.get("moderation_status") == status_filter]
    if search_query:
        items = [
            i
            for i in items
            if search_query in i.get("filename", "").lower()
            or search_query in i.get("image_id", "").lower()
            or search_query in i.get("uploader_id", "").lower()
        ]

    return jsonify({"source": source, "summary": summary, "items": items}), 200


@app.route("/api/logs/<image_id>", methods=["PATCH", "DELETE"])
def modify_moderation_log(image_id):
    """Allow human reviewers to override a moderation status or delete a log record."""
    if request.method == "DELETE":
        if DEMO_MODE:
            DEMO_STORE["logs"] = [i for i in DEMO_STORE["logs"] if i["image_id"] != image_id]
            return jsonify({"deleted": True, "image_id": image_id}), 200
        try:
            table = get_dynamodb_resource().Table(DYNAMODB_LOGS_TABLE)
            table.delete_item(Key={"image_id": image_id})
            return jsonify({"deleted": True, "image_id": image_id}), 200
        except (ClientError, NoCredentialsError, BotoCoreError) as exc:
            return jsonify({"error": str(exc)}), 500

    payload = request.get_json(silent=True) or {}
    new_status = payload.get("moderation_status", "").upper()
    reviewer = (payload.get("reviewed_by") or "ADMIN_REVIEW").strip()[:64]

    if new_status not in {"APPROVED", "FLAGGED", "REJECTED"}:
        return jsonify({"error": "Invalid moderation_status. Must be APPROVED, FLAGGED, or REJECTED."}), 400

    if DEMO_MODE:
        for item in DEMO_STORE["logs"]:
            if item["image_id"] == image_id:
                item["moderation_status"] = new_status
                item["reviewed_by"] = reviewer
                return jsonify(item), 200
        return jsonify({"error": "Record not found"}), 404

    try:
        table = get_dynamodb_resource().Table(DYNAMODB_LOGS_TABLE)
        resp = table.update_item(
            Key={"image_id": image_id},
            UpdateExpression="SET moderation_status = :s, reviewed_by = :r",
            ExpressionAttributeValues={":s": new_status, ":r": reviewer},
            ReturnValues="ALL_NEW",
        )
        return jsonify(decimal_to_native(resp.get("Attributes", {}))), 200
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        return jsonify({"error": str(exc)}), 500


# ---------------------------------------------------------------------------
# DynamoDB Moderation Policy API
# ---------------------------------------------------------------------------
@app.route("/api/policy", methods=["GET", "PUT"])
def moderation_policy():
    """Get or update the active moderation policy stored in PixelShield_ModerationPolicies."""
    if request.method == "GET":
        policy, source = get_active_policy()
        return jsonify({"source": source, "policy": policy}), 200

    data = request.get_json(silent=True) or {}
    try:
        min_conf = max(10.0, min(99.0, float(data.get("min_confidence", 60))))
        flag_thresh = max(10.0, min(99.0, float(data.get("flag_threshold", min_conf))))
        reject_thresh = max(flag_thresh, min(100.0, float(data.get("reject_threshold", 85))))
    except (TypeError, ValueError):
        return jsonify({"error": "Thresholds must be valid numbers between 10 and 100."}), 400

    blocked = data.get("blocked_categories")
    if not isinstance(blocked, list):
        blocked = list(DEFAULT_POLICY["blocked_categories"])

    updated_policy = {
        "policy_id": "default-policy",
        "policy_name": str(data.get("policy_name") or "Standard Content Safety Policy")[:80],
        "min_confidence": to_decimal(min_conf),
        "flag_threshold": to_decimal(flag_thresh),
        "reject_threshold": to_decimal(reject_thresh),
        "blocked_categories": [str(c) for c in blocked if str(c).strip()],
        "sns_alerts_enabled": bool(data.get("sns_alerts_enabled", True)),
        "updated_at": utc_now_iso(),
    }

    if DEMO_MODE:
        DEMO_STORE["policy"] = decimal_to_native(updated_policy)
        return jsonify({"source": "DEMO", "policy": DEMO_STORE["policy"]}), 200

    try:
        table = get_dynamodb_resource().Table(DYNAMODB_POLICIES_TABLE)
        table.put_item(Item=updated_policy)
        return jsonify({"source": "DYNAMODB", "policy": decimal_to_native(updated_policy)}), 200
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        return jsonify({"error": f"Failed to save policy to DynamoDB: {exc}"}), 500


# ---------------------------------------------------------------------------
# Amazon SNS Alerts & Subscriptions API
# ---------------------------------------------------------------------------
@app.route("/api/alerts", methods=["GET"])
def list_alerts():
    """Fetch SNS alert history from PixelShield_AlertHistory and current SNS subscribers."""
    alerts = []
    subscriptions = []

    if DEMO_MODE:
        alerts = list(DEMO_STORE["alerts"])
    else:
        try:
            table = get_dynamodb_resource().Table(DYNAMODB_ALERTS_TABLE)
            resp = table.scan(Limit=100)
            alerts = decimal_to_native(resp.get("Items", []))
        except (ClientError, NoCredentialsError, BotoCoreError) as exc:
            logger.warning("Could not read alerts table: %s", exc)
            alerts = list(DEMO_STORE["alerts"])

        if SNS_TOPIC_ARN:
            try:
                sns = get_sns_client()
                sub_resp = sns.list_subscriptions_by_topic(TopicArn=SNS_TOPIC_ARN)
                subscriptions = sub_resp.get("Subscriptions", [])
            except (ClientError, NoCredentialsError, BotoCoreError) as exc:
                logger.warning("Could not list SNS subscriptions: %s", exc)

    alerts.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return jsonify({"alerts": alerts, "subscriptions": subscriptions, "topic_arn": SNS_TOPIC_ARN}), 200


@app.route("/api/sns/subscribe", methods=["POST"])
def subscribe_sns_email():
    """Subscribe an email address to the configured Amazon SNS topic."""
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip()
    if not email or "@" not in email:
        return jsonify({"error": "Please enter a valid email address."}), 400

    if not SNS_TOPIC_ARN:
        return jsonify({"error": "SNS_TOPIC_ARN is not configured on the backend."}), 400

    try:
        sns = get_sns_client()
        resp = sns.subscribe(
            TopicArn=SNS_TOPIC_ARN,
            Protocol="email",
            Endpoint=email,
        )
        return jsonify(
            {
                "subscribed": True,
                "subscription_arn": resp.get("SubscriptionArn"),
                "message": f"Confirmation email sent to {email}. Click the link in the inbox to activate alerts.",
            }
        ), 200
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        return jsonify({"error": f"SNS subscribe failed: {exc}"}), 500


@app.route("/api/sns/test", methods=["POST"])
def test_sns_alert():
    """Send a test notification to the configured Amazon SNS topic."""
    if not SNS_TOPIC_ARN:
        return jsonify({"error": "SNS_TOPIC_ARN is not configured in environment variables."}), 400

    try:
        sns = get_sns_client()
        resp = sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="[Pixel Shield] Test Moderation Alert",
            Message=json.dumps(
                {
                    "event": "TEST_NOTIFICATION",
                    "service": "Pixel Shield Automated Image Moderation",
                    "timestamp": utc_now_iso(),
                    "message": "Your Amazon SNS moderation alert pipeline is connected and working.",
                },
                indent=2,
            ),
        )
        return jsonify({"sent": True, "message_id": resp.get("MessageId")}), 200
    except (ClientError, NoCredentialsError, BotoCoreError) as exc:
        return jsonify({"error": f"SNS test publish failed: {exc}"}), 500


# ---------------------------------------------------------------------------
# Entrypoint (Local Development & EC2 Production)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    logger.info("Starting Pixel Shield on %s:%s (region=%s, demo_mode=%s)", host, port, AWS_REGION, DEMO_MODE)
    app.run(host=host, port=port, debug=debug)
