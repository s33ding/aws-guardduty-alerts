import streamlit as st
import boto3
import pandas as pd
from datetime import datetime, timedelta, timezone

PROFILE = "iesb"
REGION = "us-east-1"
DETECTOR_ID = "f2cd47690ede371badfb10d0082842a1"

session = boto3.Session(profile_name=PROFILE, region_name=REGION)
gd = session.client("guardduty")
cw = session.client("cloudwatch")

st.set_page_config(page_title="GuardDuty Dashboard", layout="wide")
st.title("🛡️ GuardDuty Security Dashboard")
st.caption(f"Account 248189947068 · {REGION} · Detector {DETECTOR_ID}")

# --- Findings ---
st.header("Findings")

finding_ids = []
paginator = gd.get_paginator("list_findings")
for page in paginator.paginate(DetectorId=DETECTOR_ID, MaxResults=50):
    finding_ids.extend(page["FindingIds"])

if finding_ids:
    rows = []
    # get_findings accepts max 50 at a time
    for i in range(0, len(finding_ids), 50):
        batch = gd.get_findings(DetectorId=DETECTOR_ID, FindingIds=finding_ids[i : i + 50])
        for f in batch["Findings"]:
            rows.append(
                {
                    "Severity": f["Severity"],
                    "Type": f["Type"],
                    "Title": f["Title"],
                    "Resource": f["Resource"].get("ResourceType", ""),
                    "Count": f["Service"]["Count"],
                    "First Seen": f["Service"]["EventFirstSeen"],
                    "Last Seen": f["Service"]["EventLastSeen"],
                }
            )

    df = pd.DataFrame(rows).sort_values("Severity", ascending=False)

    # severity summary
    col1, col2, col3 = st.columns(3)
    col1.metric("High (7-8.9)", len(df[df["Severity"] >= 7]))
    col2.metric("Medium (4-6.9)", len(df[(df["Severity"] >= 4) & (df["Severity"] < 7)]))
    col3.metric("Low (1-3.9)", len(df[df["Severity"] < 4]))

    st.dataframe(df, use_container_width=True, hide_index=True)
else:
    st.info("No findings.")

# --- CloudWatch Metrics ---
st.header("GuardDuty CloudWatch Metrics")

end = datetime.now(timezone.utc)
start = end - timedelta(days=7)

METRICS = [
    ("AnalyzedBytes", "VPCFlowLogDNSLogEvents", "VPC Flow / DNS Logs (bytes)"),
    ("AnalyzedBytes", "LambdaNetworkLogs", "Lambda Network Logs (bytes)"),
    ("AnalyzedCount", "CloudTrailEvents", "CloudTrail Events"),
    ("AnalyzedCount", "S3DataEvents", "S3 Data Events"),
    ("AnalyzedCount", "KubernetesAuditLogs", "K8s Audit Logs"),
]

queries = [
    {
        "Id": f"m{i}",
        "MetricStat": {
            "Metric": {
                "Namespace": "AWS/GuardDuty",
                "MetricName": name,
                "Dimensions": [
                    {"Name": "AccountId", "Value": "248189947068"},
                    {"Name": "DataSource", "Value": ds},
                ],
            },
            "Period": 3600,
            "Stat": "Sum",
        },
    }
    for i, (name, ds, _) in enumerate(METRICS)
]

resp = cw.get_metric_data(MetricDataQueries=queries, StartTime=start, EndTime=end)

left, right = st.columns(2)
for idx, result in enumerate(resp["MetricDataResults"]):
    label = METRICS[idx][2]
    col = left if idx % 2 == 0 else right
    if result["Timestamps"]:
        chart_df = pd.DataFrame({"time": result["Timestamps"], label: result["Values"]}).sort_values("time")
        col.subheader(label)
        col.line_chart(chart_df, x="time", y=label)
    else:
        col.subheader(label)
        col.caption("No data in the last 7 days.")

# --- Runtime vCPU ---
st.header("Runtime Monitored vCPU Hours")

vcpu_queries = [
    {
        "Id": f"v{i}",
        "MetricStat": {
            "Metric": {
                "Namespace": "AWS/GuardDuty",
                "MetricName": "MonitoredVcpuHours",
                "Dimensions": [
                    {"Name": "AccountId", "Value": "248189947068"},
                    {"Name": "DataSource", "Value": ds},
                ],
            },
            "Period": 3600,
            "Stat": "Sum",
        },
    }
    for i, ds in enumerate(["RuntimeMonitoringEC2", "RuntimeMonitoringEKS", "RDS"])
]

vcpu_resp = cw.get_metric_data(MetricDataQueries=vcpu_queries, StartTime=start, EndTime=end)

vcpu_frames = {}
for idx, (result, ds_label) in enumerate(
    zip(vcpu_resp["MetricDataResults"], ["EC2 Runtime", "EKS Runtime", "RDS"])
):
    if result["Timestamps"]:
        tmp = pd.DataFrame({"time": result["Timestamps"], ds_label: result["Values"]}).set_index("time")
        vcpu_frames[ds_label] = tmp

if vcpu_frames:
    merged = pd.concat(vcpu_frames.values(), axis=1).sort_index().fillna(0)
    st.area_chart(merged)
else:
    st.caption("No vCPU data in the last 7 days.")
