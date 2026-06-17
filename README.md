# Phishing Detection Dataset Manager

A Database-Driven Phishing Detection and Analysis Management System developed as part of the **Database Management Systems (UCS310)** course at **Thapar Institute of Engineering and Technology**.

## Overview

Phishing attacks are among the most common cybersecurity threats, targeting users through fraudulent emails, malicious links, and impersonation attacks.

This project provides a structured relational database system for storing, managing, and analyzing phishing-related data, enabling efficient tracking of phishing emails, extracted features, user reports, blacklist records, and machine learning model predictions.

The system focuses on database architecture, normalization, SQL implementation, and analytical reporting.

---

## Features

- Email metadata management
- Domain reputation tracking
- IP threat intelligence storage
- Phishing feature extraction storage
- Email classification management
- User reporting system
- Detection model performance tracking
- Blacklist management
- Risk scoring analysis
- Phishing trend monitoring
- SQL views, procedures, triggers, and functions
- Transaction management using COMMIT, ROLLBACK, and SAVEPOINT

---

## Database Modules

### Email Management
Stores email sender information, subject, content, timestamps, domains, and IP addresses.

### Feature Extraction
Maintains phishing-related features such as:

- URL Count
- Suspicious Keywords
- Attachments
- Domain Reputation
- Other extracted indicators

### Classification System
Stores:

- Phishing Labels
- Legitimate Labels
- Risk Scores
- Analyst Reviews

### User Reporting
Allows users to report suspicious emails for investigation.

### Model Evaluation
Tracks machine learning model performance metrics:

- Accuracy
- Precision
- Recall
- Prediction Scores

### Blacklist Management
Maintains malicious:

- Domains
- IP Addresses
- Email Addresses

---

## Database Schema

The system consists of 11 normalized tables:

- USERS
- DOMAINS
- IP_ADDRESSES
- EMAILS
- FEATURE_TYPES
- EMAIL_FEATURES
- LABELS
- USER_REPORTS
- DETECTION_MODELS
- MODEL_PREDICTIONS
- BLACKLIST

---

## Entity Relationship Diagram

The database is designed using an ER model with properly defined:

- Primary Keys
- Foreign Keys
- Cardinality Constraints
- Referential Integrity

---

## Normalization

The schema has been normalized up to:

- First Normal Form (1NF)
- Second Normal Form (2NF)
- Third Normal Form (3NF)
- Boyce-Codd Normal Form (BCNF)

Benefits:

- Reduced redundancy
- Elimination of update anomalies
- Improved consistency
- Better scalability

---

## Technologies Used

- MySQL
- SQL
- PL/SQL
- ER Modeling
- Relational Database Design

---

## Sample Functionalities

### Analytical Queries

- Identify high-risk domains
- Track phishing trends
- Analyze false positives
- Monitor malicious IP activity
- Evaluate model performance

### Database Automation

- Stored Procedures
- Functions
- Triggers
- Cursors

### Transaction Control

- COMMIT
- ROLLBACK
- SAVEPOINT

---

## Project Structure

```text
├── Phishing_detection_DBMS.sql
├── DBMS_Project_Report.pdf
├── ER_Diagram.png
├── Relational_Schema.png
└── README.md
```

---

## Learning Outcomes

This project demonstrates practical implementation of:

- Database Design
- Normalization
- SQL Programming
- PL/SQL Development
- Referential Integrity
- Cybersecurity Data Management
- Analytical Query Design

---

## Authors

- Anushka Verma
- Tanveer Chawla
- Rajat Sharma

Department of Computer Science and Engineering

Thapar Institute of Engineering and Technology

---

## License

This project is developed for academic and educational purposes.
