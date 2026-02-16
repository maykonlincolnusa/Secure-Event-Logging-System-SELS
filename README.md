# 🔒 Secure Event Logging System (SELS)

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Latest-green.svg)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A production-ready, tamper-evident security logging API designed for SOC teams, incident response workflows, and compliance auditing. SELS provides cryptographically secured, immutable event records with built-in integrity verification.

## 🌟 Key Features

- **🔐 Cryptographic Security**: Every event is protected with SHA-256 hashing, HMAC-SHA256 signatures, and hash-chain linking
- **🛡️ Tamper Detection**: Automatic detection of any modifications to event data, signatures, or chain links
- **📊 Compliance Ready**: Built-in compliance reporting for SOC2, ISO 27001, and audit trail requirements
- **🚀 Production Oriented**: Designed for real-world deployment with Docker support and scalable architecture
- **🎯 Local-First**: Runs completely on a single machine with no cloud dependencies required
- **📈 Interactive Dashboard**: Streamlit-based security console for monitoring and testing
- **🔄 Cloud Migration Path**: Architecture designed to evolve to cloud-based infrastructure

## 🏗️ Architecture

```
┌─────────────┐
│   Client    │
└──────┬──────┘
       │
       ▼
┌─────────────────────────────────────┐
│         FastAPI API Layer           │
├─────────────────────────────────────┤
│  • Event Ingestion                  │
│  • Integrity Verification           │
│  • Compliance Reporting             │
└──────┬──────────────────┬───────────┘
       │                  │
       ▼                  ▼
┌──────────────┐   ┌──────────────┐
│ Event Service│   │  Security    │
│              │   │  Service     │
└──────┬───────┘   └──────────────┘
       │
       ▼
┌──────────────┐
│ SQLite Store │
│ (upgradeable)│
└──────────────┘
```

## 🔒 Security Model

Each event is cryptographically protected through multiple layers:

1. **Canonical Payload Hashing** - SHA-256 digest of event content
2. **Event Signature** - HMAC-SHA256 signature for authenticity
3. **Chain Linking** - Each event references the previous event's hash, creating an immutable chain
4. **Integrity Verification** - Real-time detection of any tampering attempts

### Security Guarantees

Any modification to the following will be detected:
- Event message or payload content
- Event metadata (timestamp, severity, actor, etc.)
- Hash values or signatures
- Chain link references

## 📁 Project Structure

```
.
├── app/
│   ├── config.py          # Environment-based configuration
│   ├── main.py           # FastAPI application and routes
│   ├── models.py         # Pydantic data contracts
│   ├── security.py       # Cryptographic operations
│   ├── service.py        # Core domain logic
│   └── storage.py        # Data persistence layer
├── dashboards/
│   └── streamlit_app.py  # Interactive security console
├── tests/
│   └── test_api.py       # Integration tests
├── scripts/              # Utility scripts
├── docker-compose.yml    # Container orchestration
├── Dockerfile           # Container image definition
└── requirements.txt     # Python dependencies
```

## 🚀 Quick Start

### Prerequisites

- Python 3.8 or higher
- pip package manager
- (Optional) Docker and Docker Compose

### Local Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/maykonlincolnusa/Secure-Event-Logging-System-SELS.git
   cd Secure-Event-Logging-System-SELS
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   
   # Windows
   venv\Scripts\activate
   
   # Linux/Mac
   source venv/bin/activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

5. **Start the API server**
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```

6. **Verify installation**
   ```bash
   curl http://localhost:8000/health
   ```

### Docker Deployment

1. **Build and start containers**
   ```bash
   docker compose up --build
   ```

2. **Access the API**
   ```
   http://localhost:8000
   ```

3. **View API documentation**
   ```
   http://localhost:8000/docs
   ```

## 📊 Security Console

Launch the interactive Streamlit dashboard for monitoring and testing:

```bash
streamlit run dashboards/streamlit_app.py
```

Access the console at `http://localhost:8501`

### Console Features

- **📈 Overview Dashboard**: Real-time health monitoring, event feed, integrity status, and compliance metrics
- **📝 Event Ingestion**: Create and submit security events through the UI
- **🧪 Tamper Lab**: Simulate tampering scenarios and validate detection mechanisms
- **📊 Analytics**: Visualize event patterns and security trends

## 🔌 API Reference

### Core Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | System health check |
| `/v1/events` | POST | Ingest a new security event |
| `/v1/events` | GET | Retrieve event list with filtering |
| `/v1/events/{event_id}` | GET | Get specific event details |
| `/v1/integrity/verify` | GET | Verify chain integrity |
| `/v1/reports/compliance` | GET | Generate compliance report |

### Testing Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/v1/testing/tamper/{event_id}` | POST | Simulate tampering (test mode only) |

⚠️ **Note**: Testing endpoints are disabled by default. Enable only in development environments.

## 📝 Usage Examples

### Creating a Security Event

```bash
curl -X POST http://localhost:8000/v1/events \
  -H "Content-Type: application/json" \
  -d '{
    "source": "auth-service",
    "type": "login",
    "severity": "MEDIUM",
    "actor": "user-123",
    "message": "Successful login",
    "payload": {
      "ip": "192.168.1.100",
      "user_agent": "Mozilla/5.0...",
      "session_id": "abc123"
    }
  }'
```

### Event Types and Severity Levels

**Common Event Types:**
- `login` / `logout` - Authentication events
- `access` - Resource access attempts
- `modification` - Data changes
- `security_alert` - Security incidents
- `compliance` - Compliance-related actions

**Severity Levels:**
- `LOW` - Informational events
- `MEDIUM` - Notable events requiring awareness
- `HIGH` - Security events requiring attention
- `CRITICAL` - Urgent security incidents

### Verifying Integrity

```bash
curl http://localhost:8000/v1/integrity/verify
```

**Response:**
```json
{
  "valid": true,
  "total_events": 150,
  "issues": []
}
```

### Generating Compliance Reports

```bash
curl http://localhost:8000/v1/reports/compliance
```

**Response includes:**
- Total events logged
- Event distribution by severity
- Recent high-severity events
- Time range coverage
- Compliance status indicators

## 🧪 Testing

Run the test suite:

```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run with coverage report
pytest --cov=app --cov-report=html
```

## 🌐 Cloud Migration Path

SELS is designed to scale from local deployment to enterprise cloud infrastructure:

### Database Evolution
- **Current**: SQLite (local, file-based)
- **Next**: PostgreSQL / MySQL (managed database)
- **Cloud**: Amazon RDS, Google Cloud SQL, Azure Database

### Message Queue Integration
- Add Kafka, RabbitMQ, or cloud-based PubSub
- Enable asynchronous event ingestion
- Support high-throughput scenarios

### Microservices Architecture
- Split into dedicated services:
  - Event Gateway
  - Event Collector
  - Integrity Engine
  - Reporting Service

### Secret Management
- Migrate HMAC keys to managed services:
  - AWS KMS (Key Management Service)
  - Google Cloud KMS
  - Azure Key Vault
  - HashiCorp Vault

### SIEM Integration
- Export verified events to:
  - Splunk
  - Elastic Security
  - IBM QRadar
  - Azure Sentinel

### Immutable Storage
- Archive to tamper-proof storage:
  - AWS S3 with Object Lock
  - Google Cloud Storage with retention policies
  - Azure Blob Storage with immutability

## 🛠️ Configuration

### Environment Variables

Create a `.env` file based on `.env.example`:

```bash
# API Configuration
API_HOST=0.0.0.0
API_PORT=8000
DEBUG=false

# Security
HMAC_SECRET_KEY=your-secure-random-key-here
HASH_ALGORITHM=sha256

# Database
DATABASE_PATH=./data/events.db

# Compliance
RETENTION_DAYS=365
ENABLE_TESTING_ENDPOINTS=false
```

## 🔧 Advanced Configuration

### Custom Event Schema

Extend the event model in `app/models.py`:

```python
class SecurityEvent(BaseModel):
    source: str
    type: str
    severity: str
    actor: str
    message: str
    payload: Dict[str, Any]
    # Add custom fields
    environment: Optional[str] = None
    region: Optional[str] = None
    compliance_tags: Optional[List[str]] = None
```

### Custom Integrity Checks

Add validation logic in `app/service.py`:

```python
def verify_custom_rules(self, event: EventRecord) -> List[str]:
    issues = []
    # Add custom verification logic
    if event.severity == "CRITICAL" and not event.payload.get("escalated"):
        issues.append("Critical event missing escalation flag")
    return issues
```

## 📈 Performance Considerations

- **Event Throughput**: ~1,000 events/second on modest hardware
- **Storage**: ~1KB per event on average
- **Query Performance**: Indexed searches under 100ms
- **Integrity Verification**: O(n) with optimized hash comparison

### Scaling Guidelines

- **Up to 10K events/day**: Default SQLite configuration
- **10K-100K events/day**: Consider PostgreSQL
- **100K+ events/day**: Implement message queue + multiple workers

## 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Guidelines

- Follow PEP 8 style guidelines
- Add tests for new features
- Update documentation as needed
- Ensure all tests pass before submitting PR

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- Built with [FastAPI](https://fastapi.tiangolo.com/)
- Interactive dashboards powered by [Streamlit](https://streamlit.io/)
- Cryptographic operations using Python's `hashlib` and `hmac` modules

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/maykonlincolnusa/Secure-Event-Logging-System-SELS/issues)
- **Discussions**: [GitHub Discussions](https://github.com/maykonlincolnusa/Secure-Event-Logging-System-SELS/discussions)

## 🗺️ Roadmap

- [ ] Real-time event streaming via WebSockets
- [ ] Multi-tenant support with organization isolation
- [ ] Advanced query language for event filtering
- [ ] Automated compliance report scheduling
- [ ] Blockchain-based chain anchoring
- [ ] Machine learning anomaly detection
- [ ] Mobile application for security monitoring
- [ ] Plugin system for custom integrations

---

**Built with ❤️ for security professionals and compliance teams**
