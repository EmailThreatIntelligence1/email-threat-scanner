
import streamlit as st
import joblib
import os
import re
import io
import html
from email import policy
from email.parser import BytesParser

from url_analyzer import analyze_urls
from geolocation import get_ip_location

from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table
)
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors


# -------------------------------
# PAGE CONFIGURATION
# -------------------------------

st.set_page_config(
    page_title="Email Threat Intelligence",
    page_icon="🛡️",
    layout="wide"
)

# -------------------------------
# LOAD MACHINE LEARNING MODEL
# -------------------------------

MODEL_PATH = "models/email_model.pkl"

if os.path.exists(MODEL_PATH):
    model = joblib.load(MODEL_PATH)
else:
    model = None

# -------------------------------
# SESSION DATA
# -------------------------------

if "analyses" not in st.session_state:
    st.session_state.analyses = []

if "last_analysis" not in st.session_state:
    st.session_state.last_analysis = {}

# -------------------------------
# HEADER
# -------------------------------

st.title("🛡️ AI-Powered Email Threat Detection")

st.subheader(
    "Geolocation and Forensic Intelligence Platform"
)

st.write(
    "A platform for email threat detection, "
    "URL analysis and digital forensic investigation."
)

# -------------------------------
# SIDEBAR
# -------------------------------

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Choose a Module",
    [
        "Dashboard",
        "Email Detection",
        "URL Analysis",
        "Geolocation",
        "Forensic Intelligence",
        "Reports"
    ]
)

# -------------------------------
# DASHBOARD
# -------------------------------

if page == "Dashboard":

    st.header("Security Dashboard")

    total = len(st.session_state.analyses)

    phishing = sum(
        1 for item in st.session_state.analyses
        if item["prediction"] == "phishing"
    )

    legitimate = sum(
        1 for item in st.session_state.analyses
        if item["prediction"] == "legitimate"
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Emails Analysed", total)
    col2.metric("Phishing Detected", phishing)
    col3.metric("Legitimate Emails", legitimate)

    st.info("Select a module from the sidebar.")

# -------------------------------
# EMAIL DETECTION
# -------------------------------

elif page == "Email Detection":

    st.header("Email Threat Detection")

    email_text = st.text_area(
        "Paste email content:",
        height=250
    )

    if st.button("Analyze Email"):

        if not email_text.strip():

            st.warning("Please enter an email.")

        elif model is None:

            st.error("Model not found. Run train_model.py.")

        else:

            prediction = model.predict([email_text])[0]

            st.subheader("Detection Result")

            if prediction == "phishing":
                st.error("Phishing Email Detected!")
            else:
                st.success("Email Classified as Legitimate")

            st.write("Prediction:", prediction)

            st.session_state.analyses.append({
                "prediction": prediction,
                "email": email_text
            })

            st.session_state.last_analysis = {
                "prediction": prediction,
                "email": email_text
            }

# -------------------------------
# URL ANALYSIS
# -------------------------------

elif page == "URL Analysis":

    st.header("Suspicious URL Analysis")

    email_input = st.text_area(
        "Paste email content or URLs:",
        height=200
    )

    if st.button("Analyze URLs"):

        results = analyze_urls(email_input)

        if results:

            for item in results:

                st.write("URL:", item["url"])
                st.write("Domain:", item["domain"])

                if item["suspicious"]:

                    st.error("Suspicious URL")

                    for reason in item["reasons"]:
                        st.write("- " + reason)

                else:

                    st.success(
                        "No suspicious patterns detected"
                    )

            st.session_state.last_analysis["urls"] = results

        else:

            st.warning("No URLs found.")

# -------------------------------
# IP GEOLOCATION
# -------------------------------

elif page == "Geolocation":

    st.header("IP Geolocation")

    ip_address = st.text_input(
        "Enter a public IP address:",
        placeholder="8.8.8.8"
    )

    if st.button("Find IP Location"):

        if ip_address.strip():

            result = get_ip_location(ip_address.strip())

            if result["status"] == "success":

                st.success("IP Location Found")

                st.write("IP Address:", result["ip"])
                st.write("City:", result["city"])
                st.write("Region:", result["region"])
                st.write("Country:", result["country"])
                st.write("ISP:", result["isp"])

                if (
                    result["latitude"] is not None
                    and result["longitude"] is not None
                ):

                    st.map({
                        "latitude": [result["latitude"]],
                        "longitude": [result["longitude"]]
                    })

                st.session_state.last_analysis["geolocation"] = result

            else:

                st.error(result["message"])

        else:

            st.warning("Enter an IP address.")

# -------------------------------
# FORENSIC INTELLIGENCE
# -------------------------------

elif page == "Forensic Intelligence":

    st.header("Email Forensic Intelligence")

    uploaded_file = st.file_uploader(
        "Upload an email file (.eml)",
        type=["eml"]
    )

    if uploaded_file is not None:

        try:
            message = BytesParser(
                policy=policy.default
            ).parsebytes(uploaded_file.getvalue())

            st.write("Detected headers:", list(message.items()))

            headers = {
                key.lower(): str(value)
                for key, value in message.items()
            }

            sender = headers.get("from", "Not available")
            receiver = headers.get("to", "Not available")
            subject = headers.get("subject", "Not available")
            date = headers.get("date", "Not available")
            message_id = headers.get("message-id", "Not available")
            raw_headers = str(message)

            ip_addresses = list(set(
                re.findall(
                    r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
                    raw_headers
                )
            ))

            st.subheader("Extracted Email Information")

            st.write("Sender:", str(sender))
            st.write("Receiver:", str(receiver))
            st.write("Subject:", str(subject))
            st.write("Date:", str(date))
            st.write("Message ID:", str(message_id))

            st.subheader("IP Addresses in Headers")

            if ip_addresses:
                for ip in ip_addresses:
                    st.write(ip)
            else:
                st.write("No IP addresses found.")

            forensic_result = {
                "sender": str(sender),
                "receiver": str(receiver),
                "subject": str(subject),
                "date": str(date),
                "message_id": str(message_id),
                "ip_addresses": ip_addresses
            }

            st.session_state.last_analysis["forensics"] = forensic_result

        except Exception as error:

            st.error("Could not read the email file.")
            st.write(str(error))

# -------------------------------
# PDF REPORT GENERATION
# -------------------------------

elif page == "Reports":

    st.header("Investigation Reports")

    st.write(
        "Generate a PDF report from the available analysis results."
    )

    if st.button("Generate PDF Report"):

        report_data = st.session_state.last_analysis

        if not report_data:

            st.warning(
                "Perform an email or forensic analysis first."
            )

        else:

            buffer = io.BytesIO()

            document = SimpleDocTemplate(buffer)

            styles = getSampleStyleSheet()

            elements = []

            elements.append(
                Paragraph(
                    "Email Threat Investigation Report",
                    styles["Title"]
                )
            )

            elements.append(Spacer(1, 20))

            for key, value in report_data.items():

                safe_key = html.escape(str(key))
                safe_value = html.escape(str(value))

                elements.append(
                    Paragraph(
                        "<b>" + safe_key + ":</b> " + safe_value,
                        styles["BodyText"]
                    )
                )

                elements.append(Spacer(1, 10))

            document.build(elements)

            buffer.seek(0)

            st.download_button(
                label="Download PDF Report",
                data=buffer.getvalue(),
                file_name="email_threat_report.pdf",
                mime="application/pdf"
            )

            st.success("PDF report generated successfully!")
