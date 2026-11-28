# AI-Powered Phishing Campaign Detection and Autonomous Response System

An AI-powered cybersecurity platform that detects phishing emails, identifies relationships between coordinated phishing attacks, and simulates automated incident response actions.

The system combines rule-based threat detection with a locally hosted Large Language Model (LLM) to analyze email content, evaluate suspicious indicators, and generate explainable risk scores. It goes beyond individual email detection by correlating related phishing attempts into campaigns, identifying shared attack infrastructure, and tracking potentially affected recipients.

---

## Key Features

- **Email Forensics:** Extracts sender details, recipients, subject lines, email body, URLs, attachments, and authentication headers from uploaded `.eml` files.

- **Multi-Layer Phishing Detection:** Identifies suspicious URLs, sender mismatches, misleading display names, risky attachments, urgency patterns, and SPF, DKIM, and DMARC authentication failures.

- **Hybrid AI Threat Scoring:** Combines rule-based detection with contextual analysis from a locally hosted Ollama model (`qwen2.5:3b`) using a 60:40 weighting between rule-based and LLM scores.

- **Phishing Campaign Correlation:** Identifies relationships between phishing emails using sender domains, shared URL domains, subject similarity, email body similarity, and attack types.

- **Campaign Relationship Graph:** Uses NetworkX to visualize relationships between phishing campaigns, analyzed emails, recipients, and suspicious domains.

- **Risk-Based SOAR Simulation:** Selects incident response playbooks based on threat severity, including monitoring, simulated quarantine, domain blocking, and campaign containment.

- **Gmail Inbox Analysis:** Integrates with Gmail through Google OAuth 2.0 authentication to analyze inbox messages using read-only permissions.

- **Explainable Threat Reports:** Provides individual detection rule contributions, threat classifications, incident records, and downloadable text reports.

---

## Workflow Architecture

The system follows a multi-stage workflow that integrates email analysis, AI-based threat assessment, campaign correlation, and automated response simulation.

```mermaid
flowchart TD
    A[Email Input] --> B[Email Parsing]
    B --> C[Rule-Based Detection]
    C --> D[Local LLM Analysis]
    D --> E[Hybrid Threat Scoring]
    E --> F[Risk Classification]
    F --> G[Campaign Correlation]
    G --> H[SOAR Response Engine]
    H --> I[Incident Storage]
    I --> J[Threat Reports and Dashboard]
```

### Workflow Stages

1. **Email Collection:** Accepts individual or multiple `.eml` files and retrieves emails from Gmail when authorized.

2. **Email Parsing:** Extracts email headers, sender information, message content, URLs, attachments, and authentication results.

3. **Rule-Based Detection:** Evaluates suspicious indicators and calculates weighted risk contributions.

4. **LLM Analysis:** Uses the local Ollama model to perform contextual analysis based on parsed email information and detection findings.

5. **Hybrid Threat Scoring:** Combines rule-based and LLM scores to generate a final risk score and severity classification.

6. **Campaign Correlation:** Compares analyzed emails with existing records to identify related phishing attempts.

7. **Incident Response:** Selects an appropriate simulated SOAR playbook according to the detected threat severity.

8. **Reporting and Storage:** Stores analysis results, incident records, and campaign information for further investigation.

---

## Threat Scoring and Risk Classification

The system uses a hybrid scoring mechanism to improve phishing detection by combining deterministic rules with contextual AI analysis.

### Scoring Mechanism

| Analysis Component | Contribution |
|---|---:|
| Rule-Based Detection | 60% |
| Local LLM Analysis | 40% |

**Final Score Calculation:**

```text
Final Score = (0.6 × Rule Score) + (0.4 × LLM Score)
```

When the LLM is unavailable, the system falls back to rule-based scoring.

### Risk Classification

| Score Range | Severity |
|---|---|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

Each detection rule contributes to the overall risk score, allowing the dashboard to explain why an email was classified as suspicious.

---

## Phishing Campaign Detection

Instead of treating every phishing email as an isolated incident, the campaign correlation engine identifies similarities between multiple suspicious emails.

### Correlation Factors

| Correlation Factor | Maximum Score |
|---|---:|
| Sender Domain Match | 25 |
| Shared URL Domains | 25 |
| Subject Similarity | 20 |
| Email Body Similarity | 20 |
| Matching Attack Type | 10 |

Emails with a combined similarity score of **55 or above** can be grouped into the same phishing campaign.

### Campaign Intelligence

The campaign engine identifies and tracks:

- Related email records.
- Common sender and URL domains.
- Potentially affected recipients.
- Campaign risk levels.
- Campaign containment status.

NetworkX is used to visualize the relationships between emails, domains, recipients, and identified campaigns through an interactive relationship graph.

---

## Risk-Based Incident Response

The SOAR simulation engine automatically selects response actions based on the final threat severity.

| Severity | Response Action |
|---|---|
| Low | Monitor and log suspicious activity. |
| Medium | Simulate email quarantine. |
| High | Simulate quarantine and suspicious domain blocking. |
| Critical | Extend domain blocking across the campaign and log a simulated SOC escalation. |

**Note:** All incident response actions are simulated within the application. They do not perform actual mailbox deletion or infrastructure-level domain blocking.

---

## Project Structure

```text
AI-Phishing-Campaign-Detection/
│
├── backend/
│   ├── main.py                  # FastAPI application entry point
│   ├── database.py              # Database configuration
│   ├── models.py                # Database models
│   ├── email_parser.py          # Email extraction and parsing
│   ├── url_analyzer.py          # Suspicious URL analysis
│   ├── threat_engine.py         # Rule-based threat detection
│   ├── ollama_client.py         # Local LLM integration
│   ├── campaign_engine.py       # Phishing campaign correlation
│   ├── soar_engine.py            # Incident response simulation
│   ├── gmail_client.py          # Gmail API integration
│   └── schemas.py               # API request and response schemas
│
├── frontend/
│   └── app.py                   # Streamlit dashboard
│
├── data/
│   ├── samples/                 # Sample email files
│   ├── quarantine/              # Quarantined email records
│   └── reports/                 # Generated threat reports
│
├── scripts/
│   ├── migrate_db.py            # Database migration
│   └── gmail_auth.py            # Gmail authentication
│
├── tests/                       # Project test cases
│
├── requirements.txt             # Python dependencies
├── .env.example                 # Environment configuration template
├── .gitignore
└── README.md
```

---

## Getting Started

### 1. Prerequisites

Ensure the following are installed:

- Python 3.10 or later
- Ollama
- Git

### 2. Clone the Repository

```bash
git clone https://github.com/Saranyaa05/AI-Phishing-Campaign-Detection.git

cd AI-Phishing-Campaign-Detection
```

### 3. Create a Virtual Environment

```bash
python -m venv venv

venv\Scripts\activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Configure Ollama

Install Ollama and download the required language model:

```bash
ollama pull qwen2.5:3b
```

Ensure the Ollama service is running before starting the application.

### 6. Configure Environment Variables

Create your environment configuration file:

```bash
copy .env.example .env
```

Update the environment variables if required.

### 7. Start the Backend

Run the FastAPI backend:

```bash
uvicorn backend.main:app --reload
```

API documentation:

`http://127.0.0.1:8000/docs`

### 8. Launch the Frontend Dashboard

Open a separate terminal and execute:

```bash
streamlit run frontend/app.py
```

Access the dashboard:

`http://localhost:8501`

---

## Gmail Integration

The platform supports Gmail inbox analysis through Google's OAuth 2.0 authentication.

### Configuration Steps

1. Create a project in Google Cloud Console.
2. Enable the Gmail API.
3. Configure the OAuth consent screen and authorized test users.
4. Create and download OAuth credentials.
5. Connect your Gmail account through the application's Inbox interface.

The application requests the `gmail.readonly` permission, allowing it to retrieve and analyze emails without sending, deleting, or modifying messages.

**Security:** OAuth credentials and generated access tokens must remain local and should never be committed to the repository.

---

## Testing

The project uses Pytest for testing its core components.

Run the test suite:

```bash
pip install pytest

pytest tests/ -v
```

The tests cover:

- Email parsing.
- URL analysis.
- Threat scoring.
- Phishing campaign correlation.

---

## Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| Backend Framework | FastAPI, Uvicorn |
| Frontend Framework | Streamlit |
| Database | SQLite, SQLAlchemy |
| AI / LLM | Ollama, Qwen 2.5 3B |
| Email Processing | Python Email Library |
| Campaign Correlation | Python, difflib |
| Graph Visualization | NetworkX |
| Data Visualization | Plotly |
| Gmail Integration | Gmail API, Google OAuth 2.0 |
| Testing Framework | Pytest |

---

## Future Scope

- Integration with external threat intelligence services.
- Improved campaign correlation across larger email datasets.
- Additional email authentication and security checks.
- Advanced incident investigation and reporting capabilities.

---

## About the Project

The **AI-Powered Phishing Campaign Detection and Autonomous Response System** is an academic capstone project focused on strengthening email security through artificial intelligence, explainable threat detection, phishing campaign identification, and automated incident response simulation.

The project demonstrates how rule-based security mechanisms and locally hosted AI models can work together to identify phishing threats, investigate coordinated attacks, and support security operations.
