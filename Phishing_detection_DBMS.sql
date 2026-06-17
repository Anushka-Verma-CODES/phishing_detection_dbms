CREATE DATABASE phishing_db;
USE phishing_db;
CREATE TABLE USERS (
    user_id      INT             NOT NULL AUTO_INCREMENT,
    name         VARCHAR(100)    NOT NULL,
    email        VARCHAR(150)    NOT NULL,
    role         ENUM('Administrator','Analyst','Reporter') NOT NULL,
    created_at   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_users PRIMARY KEY (user_id),
    CONSTRAINT uq_users_email UNIQUE (email)
);
CREATE TABLE DOMAINS (
    domain_id       INT             NOT NULL AUTO_INCREMENT,
    domain_name     VARCHAR(255)    NOT NULL,
    is_blacklisted  CHAR(1)         NOT NULL DEFAULT 'N',
    risk_score      DECIMAL(5,2)    DEFAULT 0.00,
    first_detected  DATE,
    last_updated    DATE,
    CONSTRAINT pk_domains PRIMARY KEY (domain_id),
    CONSTRAINT uq_domain_name UNIQUE (domain_name),
    CONSTRAINT chk_blacklisted CHECK (is_blacklisted IN ('Y','N')),
    CONSTRAINT chk_domain_risk CHECK (risk_score BETWEEN 0 AND 100)
);
CREATE TABLE IP_ADDRESSES (
    ip_id          INT             NOT NULL AUTO_INCREMENT,
    ip_address     VARCHAR(45)     NOT NULL,
    country        VARCHAR(100),
    is_malicious   CHAR(1)         NOT NULL DEFAULT 'N',
    risk_score     DECIMAL(5,2)    DEFAULT 0.00,
    last_checked   DATE,
    CONSTRAINT pk_ip PRIMARY KEY (ip_id),
    CONSTRAINT uq_ip_address UNIQUE (ip_address),
    CONSTRAINT chk_malicious CHECK (is_malicious IN ('Y','N')),
    CONSTRAINT chk_ip_risk CHECK (risk_score BETWEEN 0 AND 100)
);
CREATE TABLE FEATURE_TYPES (
    feature_type_id   INT             NOT NULL AUTO_INCREMENT,
    feature_name      VARCHAR(100)    NOT NULL,
    description       VARCHAR(500),
    CONSTRAINT pk_feature_types PRIMARY KEY (feature_type_id),
    CONSTRAINT uq_feature_name UNIQUE (feature_name)
);
CREATE TABLE DETECTION_MODELS (
    model_id          INT             NOT NULL AUTO_INCREMENT,
    model_name        VARCHAR(150)    NOT NULL,
    version           VARCHAR(50)     NOT NULL,
    accuracy          DECIMAL(5,4),
    precision_score   DECIMAL(5,4),
    recall_score      DECIMAL(5,4),
    deployment_date   DATE,
    CONSTRAINT pk_models PRIMARY KEY (model_id),
    CONSTRAINT uq_model_version UNIQUE (model_name, version)
);
CREATE TABLE EMAILS (
    email_id             INT             NOT NULL AUTO_INCREMENT,
    sender_email         VARCHAR(200)    NOT NULL,
    receiver_email       VARCHAR(200)    NOT NULL,
    subject              VARCHAR(500),
    body_text            TEXT,
    received_timestamp   DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    domain_id            INT,
    ip_id                INT,
    CONSTRAINT pk_emails PRIMARY KEY (email_id),
    CONSTRAINT fk_emails_domain FOREIGN KEY (domain_id)
        REFERENCES DOMAINS(domain_id) ON DELETE SET NULL,
    CONSTRAINT fk_emails_ip FOREIGN KEY (ip_id)
        REFERENCES IP_ADDRESSES(ip_id) ON DELETE SET NULL
);
CREATE TABLE EMAIL_FEATURES (
    email_id          INT             NOT NULL,
    feature_type_id   INT             NOT NULL,
    feature_value     VARCHAR(200)    NOT NULL,
    CONSTRAINT pk_email_features PRIMARY KEY (email_id, feature_type_id),
    CONSTRAINT fk_ef_email FOREIGN KEY (email_id)
        REFERENCES EMAILS(email_id) ON DELETE CASCADE,
    CONSTRAINT fk_ef_feature FOREIGN KEY (feature_type_id)
        REFERENCES FEATURE_TYPES(feature_type_id) ON DELETE RESTRICT
);
CREATE TABLE LABELS (
    label_id         INT             NOT NULL AUTO_INCREMENT,
    email_id         INT             NOT NULL,
    classification   ENUM('Phishing','Legitimate') NOT NULL,
    risk_score       DECIMAL(5,2)    DEFAULT 0.00,
    labeled_by       INT             NOT NULL,
    labeled_date     DATE            NOT NULL DEFAULT (CURRENT_DATE),
    CONSTRAINT pk_labels PRIMARY KEY (label_id),
    CONSTRAINT fk_labels_email FOREIGN KEY (email_id)
        REFERENCES EMAILS(email_id) ON DELETE CASCADE,
    CONSTRAINT fk_labels_user FOREIGN KEY (labeled_by)
        REFERENCES USERS(user_id) ON DELETE RESTRICT,
    CONSTRAINT chk_label_risk CHECK (risk_score BETWEEN 0 AND 100)
);
CREATE TABLE USER_REPORTS (
    report_id      INT             NOT NULL AUTO_INCREMENT,
    email_id       INT             NOT NULL,
    user_id        INT             NOT NULL,
    report_reason  VARCHAR(500)    NOT NULL,
    report_date    DATE            NOT NULL DEFAULT (CURRENT_DATE),
    status         ENUM('Pending','Reviewed','Dismissed') NOT NULL DEFAULT 'Pending',
    CONSTRAINT pk_reports PRIMARY KEY (report_id),
    CONSTRAINT fk_reports_email FOREIGN KEY (email_id)
        REFERENCES EMAILS(email_id) ON DELETE CASCADE,
    CONSTRAINT fk_reports_user FOREIGN KEY (user_id)
        REFERENCES USERS(user_id) ON DELETE RESTRICT
);
CREATE TABLE MODEL_PREDICTIONS (
    prediction_id     INT             NOT NULL AUTO_INCREMENT,
    email_id          INT             NOT NULL,
    model_id          INT             NOT NULL,
    predicted_label   ENUM('Phishing','Legitimate') NOT NULL,
    predicted_score   DECIMAL(5,4),
    actual_label      ENUM('Phishing','Legitimate'),
    actual_score      DECIMAL(5,4),
    prediction_date   DATE            NOT NULL DEFAULT (CURRENT_DATE),
    CONSTRAINT pk_predictions PRIMARY KEY (prediction_id),
    CONSTRAINT fk_pred_email FOREIGN KEY (email_id)
        REFERENCES EMAILS(email_id) ON DELETE CASCADE,
    CONSTRAINT fk_pred_model FOREIGN KEY (model_id)
        REFERENCES DETECTION_MODELS(model_id) ON DELETE RESTRICT
);
CREATE TABLE BLACKLIST (
    blacklist_id   INT             NOT NULL AUTO_INCREMENT,
    entity_type    ENUM('Domain','IP','Email') NOT NULL,
    entity_value   VARCHAR(255)    NOT NULL,
    added_date     DATE            NOT NULL DEFAULT (CURRENT_DATE),
    reason         VARCHAR(500),
    added_by       INT             NOT NULL,
    active_flag    CHAR(1)         NOT NULL DEFAULT 'Y',
    CONSTRAINT pk_blacklist PRIMARY KEY (blacklist_id),
    CONSTRAINT fk_blacklist_user FOREIGN KEY (added_by)
        REFERENCES USERS(user_id) ON DELETE RESTRICT,
    CONSTRAINT chk_active_flag CHECK (active_flag IN ('Y','N'))
);

INSERT INTO USERS (name, email, role) VALUES
    ('Anushka Verma',  'anushka@tiet.ac.in',  'Administrator'),
    ('Tanveer Chawla', 'tanveer@tiet.ac.in',  'Analyst'),
    ('Rajat Sharma',   'rajat@tiet.ac.in',    'Analyst'),
    ('Priya Singh',    'priya@tiet.ac.in',    'Reporter'),
    ('Ravi Kumar',     'ravi@tiet.ac.in',     'Reporter');

INSERT INTO DOMAINS (domain_name, is_blacklisted, risk_score, first_detected, last_updated) VALUES
    ('secure-bank-login.com',  'Y', 92.50, '2024-01-10', '2024-12-01'),
    ('verify-account-now.net', 'Y', 88.00, '2024-03-15', '2024-11-20'),
    ('gmail.com',              'N',  2.00, '2020-01-01', '2024-12-01'),
    ('phish-credentials.org',  'Y', 97.00, '2024-06-05', '2024-12-15'),
    ('tiet.ac.in',             'N',  1.50, '2019-01-01', '2024-12-01');
INSERT INTO IP_ADDRESSES (ip_address, country, is_malicious, risk_score, last_checked) VALUES
    ('192.168.1.101', 'Russia',        'Y', 85.00, '2024-12-01'),
    ('10.0.0.55',     'China',         'Y', 78.50, '2024-11-28'),
    ('172.16.0.12',   'India',         'N',  5.00, '2024-12-10'),
    ('203.0.113.45',  'United States', 'N',  3.00, '2024-12-05'),
    ('198.51.100.22', 'Brazil',        'Y', 70.00, '2024-12-02');
INSERT INTO EMAILS (sender_email, receiver_email, subject, body_text,
                    received_timestamp, domain_id, ip_id) VALUES
    ('support@secure-bank-login.com', 'priya@tiet.ac.in',
     'Urgent: Verify Your Account', 'Click here to verify your bank account.',
     '2024-12-01 10:30:00', 1, 1),
    ('no-reply@verify-account-now.net', 'ravi@tiet.ac.in',
     'Password Reset Required', 'Your password has expired. Reset now.',
     '2024-12-02 09:15:00', 2, 2),
    ('newsletter@gmail.com', 'anushka@tiet.ac.in',
     'Monthly Newsletter', 'Here is your monthly update from our team.',
     '2024-12-03 14:00:00', 3, 3),
    ('admin@phish-credentials.org', 'tanveer@tiet.ac.in',
     'Your Account Has Been Compromised', 'Login immediately to secure account.',
     '2024-12-04 08:45:00', 4, 5),
    ('info@tiet.ac.in', 'rajat@tiet.ac.in',
     'Exam Schedule Released', 'Please find the exam schedule attached.',
     '2024-12-05 11:00:00', 5, 4);
INSERT INTO FEATURE_TYPES (feature_name, description) VALUES
    ('URL Count',        'Total number of URLs found in the email body'),
    ('Has Attachment',   'Whether the email contains an attachment (1=Yes, 0=No)'),
    ('SPF Fail',         'Whether the sender domain failed SPF validation (1=Yes, 0=No)'),
    ('Link Mismatch',    'Whether displayed link text differs from actual URL'),
    ('Suspicious Words', 'Count of suspicious keywords such as urgent, verify, click');
INSERT INTO EMAIL_FEATURES (email_id, feature_type_id, feature_value) VALUES
    (1, 1, '5'),  (1, 2, '1'),  (1, 3, '1'),  (1, 4, '1'),  (1, 5, '4'),
    (2, 1, '3'),  (2, 2, '0'),  (2, 3, '1'),  (2, 4, '1'),  (2, 5, '3'),
    (3, 1, '1'),  (3, 2, '0'),  (3, 3, '0'),  (3, 4, '0'),  (3, 5, '0'),
    (4, 1, '7'),  (4, 2, '1'),  (4, 3, '1'),  (4, 4, '1'),  (4, 5, '6'),
    (5, 1, '0'),  (5, 2, '1'),  (5, 3, '0'),  (5, 4, '0'),  (5, 5, '0');
INSERT INTO DETECTION_MODELS (model_name, version, accuracy, precision_score,
                               recall_score, deployment_date) VALUES
    ('Random Forest',      'v1.0', 0.9210, 0.9150, 0.9080, '2024-01-15'),
    ('Logistic Regression','v2.1', 0.8750, 0.8600, 0.8820, '2024-03-20'),
    ('SVM Classifier',     'v1.3', 0.9050, 0.8990, 0.9100, '2024-06-10');
INSERT INTO LABELS (email_id, classification, risk_score, labeled_by, labeled_date) VALUES
    (1, 'Phishing',   92.00, 2, '2024-12-01'),
    (2, 'Phishing',   87.50, 2, '2024-12-02'),
    (3, 'Legitimate',  3.00, 3, '2024-12-03'),
    (4, 'Phishing',   96.00, 3, '2024-12-04'),
    (5, 'Legitimate',  2.00, 2, '2024-12-05'),
    (1, 'Phishing',   94.00, 3, '2024-12-06');  
INSERT INTO USER_REPORTS (email_id, user_id, report_reason, report_date, status) VALUES
    (1, 4, 'Suspicious login link asking for bank credentials.', '2024-12-01', 'Reviewed'),
    (2, 5, 'Email asks to reset password via untrusted link.',   '2024-12-02', 'Reviewed'),
    (4, 4, 'Urgent language and credential harvesting attempt.', '2024-12-04', 'Pending'),
    (4, 5, 'Recognised domain pattern from known phishing list.','2024-12-05', 'Pending');
INSERT INTO MODEL_PREDICTIONS (email_id, model_id, predicted_label, predicted_score,
                                actual_label, actual_score, prediction_date) VALUES
    (1, 1, 'Phishing',   0.9450, 'Phishing',   0.9200, '2024-12-01'),
    (2, 1, 'Phishing',   0.8900, 'Phishing',   0.8750, '2024-12-02'),
    (3, 1, 'Legitimate', 0.9600, 'Legitimate', 0.9700, '2024-12-03'),
    (4, 2, 'Phishing',   0.9100, 'Phishing',   0.9600, '2024-12-04'),
    (5, 2, 'Legitimate', 0.8800, 'Legitimate', 0.9800, '2024-12-05'),
    (1, 3, 'Phishing',   0.9300, 'Phishing',   0.9200, '2024-12-06');
INSERT INTO BLACKLIST (entity_type, entity_value, added_date, reason, added_by, active_flag) VALUES
    ('Domain', 'secure-bank-login.com',  '2024-01-10', 'Known credential phishing domain', 1, 'Y'),
    ('Domain', 'verify-account-now.net', '2024-03-15', 'Password reset phishing campaign', 1, 'Y'),
    ('IP',     '192.168.1.101',          '2024-12-01', 'Identified as phishing mail server', 1, 'Y'),
    ('IP',     '10.0.0.55',              '2024-11-28', 'Linked to spam and phishing network', 1, 'Y'),
    ('Email',  'admin@phish-credentials.org','2024-06-05','Credential harvesting sender',  2, 'Y');

CREATE OR REPLACE VIEW vw_phishing_summary AS
SELECT  e.email_id,
        e.sender_email,
        e.received_timestamp,
        d.domain_name,
        d.risk_score    AS domain_risk_score,
        ip.ip_address,
        ip.country,
        ip.is_malicious,
        l.classification,
        l.risk_score    AS label_risk_score,
        u.name          AS labeled_by_name
FROM    EMAILS        e
JOIN    DOMAINS       d  ON e.domain_id  = d.domain_id
JOIN    IP_ADDRESSES  ip ON e.ip_id      = ip.ip_id
JOIN    LABELS        l  ON e.email_id   = l.email_id
JOIN    USERS         u  ON l.labeled_by = u.user_id
WHERE   l.classification = 'Phishing';

CREATE OR REPLACE VIEW vw_model_performance AS
SELECT  dm.model_name,
        dm.version,
        COUNT(mp.prediction_id)                                  AS total_predictions,
        SUM(mp.predicted_label = mp.actual_label)                AS correct_predictions,
        ROUND(SUM(mp.predicted_label = mp.actual_label)
              / COUNT(mp.prediction_id) * 100, 2)               AS live_accuracy_pct,
        SUM(mp.predicted_label = 'Legitimate'
            AND mp.actual_label = 'Phishing')                   AS false_positives
FROM    DETECTION_MODELS  dm
JOIN    MODEL_PREDICTIONS mp ON dm.model_id = mp.model_id
GROUP BY dm.model_id, dm.model_name, dm.version;

CREATE OR REPLACE VIEW vw_active_blacklist AS
SELECT  b.blacklist_id,
        b.entity_type,
        b.entity_value,
        b.added_date,
        b.reason,
        u.name AS added_by_name
FROM    BLACKLIST b
JOIN    USERS     u ON b.added_by = u.user_id
WHERE   b.active_flag = 'Y'
ORDER BY b.added_date DESC;

CREATE OR REPLACE VIEW vw_pending_reports AS
SELECT  r.report_id,
        u.name          AS reported_by,
        e.sender_email,
        e.subject,
        r.report_reason,
        r.report_date
FROM    USER_REPORTS r
JOIN    USERS        u ON r.user_id  = u.user_id
JOIN    EMAILS       e ON r.email_id = e.email_id
WHERE   r.status = 'Pending'
ORDER BY r.report_date ASC;

DELIMITER $$
CREATE PROCEDURE sp_add_email_with_features(
    IN  p_sender        VARCHAR(200),
    IN  p_receiver      VARCHAR(200),
    IN  p_subject       VARCHAR(500),
    IN  p_body          TEXT,
    IN  p_domain_id     INT,
    IN  p_ip_id         INT,
    IN  p_url_count     VARCHAR(10),
    IN  p_has_attach    VARCHAR(5),
    IN  p_spf_fail      VARCHAR(5),
    OUT p_new_email_id  INT
)
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;

    START TRANSACTION;

    INSERT INTO EMAILS (sender_email, receiver_email, subject, body_text,
                        received_timestamp, domain_id, ip_id)
    VALUES (p_sender, p_receiver, p_subject, p_body,
            NOW(), p_domain_id, p_ip_id);

    SET p_new_email_id = LAST_INSERT_ID();

    -- Insert URL Count feature (feature_type_id = 1)
    INSERT INTO EMAIL_FEATURES (email_id, feature_type_id, feature_value)
    VALUES (p_new_email_id, 1, p_url_count);

    -- Insert Has Attachment feature (feature_type_id = 2)
    INSERT INTO EMAIL_FEATURES (email_id, feature_type_id, feature_value)
    VALUES (p_new_email_id, 2, p_has_attach);

    -- Insert SPF Fail feature (feature_type_id = 3)
    INSERT INTO EMAIL_FEATURES (email_id, feature_type_id, feature_value)
    VALUES (p_new_email_id, 3, p_spf_fail);

    COMMIT;
END$$
DELIMITER ;

-- Usage:
CALL sp_add_email_with_features(
    'attacker@phish-credentials.org', 'victim@gmail.com',
    'Confirm Your Identity', 'Click the link to verify.',
    4, 1, '6', '1', '1', @new_id
);
SELECT @new_id AS new_email_id;

DELIMITER $$
CREATE PROCEDURE sp_submit_report(
    IN p_email_id INT,
    IN p_user_id  INT,
    IN p_reason   VARCHAR(500)
)
BEGIN
    DECLARE v_domain_id    INT;
    DECLARE v_report_count INT;

    INSERT INTO USER_REPORTS (email_id, user_id, report_reason,
                               report_date, status)
    VALUES (p_email_id, p_user_id, p_reason, CURRENT_DATE, 'Pending');

    -- Check if this domain has accumulated 3+ reports
    SELECT e.domain_id INTO v_domain_id
    FROM   EMAILS e WHERE e.email_id = p_email_id;

    SELECT COUNT(*) INTO v_report_count
    FROM   USER_REPORTS r
    JOIN   EMAILS e ON r.email_id = e.email_id
    WHERE  e.domain_id = v_domain_id;

    IF v_report_count >= 3 THEN
        UPDATE DOMAINS
        SET    is_blacklisted = 'Y',
               risk_score     = LEAST(risk_score + 5.00, 100.00),
               last_updated   = CURRENT_DATE
        WHERE  domain_id = v_domain_id;
    END IF;
END$$
DELIMITER ;

DELIMITER $$
CREATE PROCEDURE sp_update_model_accuracy(IN p_model_id INT)
BEGIN
    DECLARE v_total    INT;
    DECLARE v_correct  INT;
    DECLARE v_accuracy DECIMAL(5,4);

    SELECT COUNT(*),
           SUM(predicted_label = actual_label)
    INTO   v_total, v_correct
    FROM   MODEL_PREDICTIONS
    WHERE  model_id = p_model_id;

    IF v_total > 0 THEN
        SET v_accuracy = v_correct / v_total;
        UPDATE DETECTION_MODELS
        SET    accuracy = v_accuracy
        WHERE  model_id = p_model_id;
        SELECT CONCAT('Updated accuracy for model ', p_model_id,
                      ' to ', ROUND(v_accuracy*100,2), '%') AS result;
    ELSE
        SELECT 'No predictions found for this model.' AS result;
    END IF;
END$$
DELIMITER ;

DELIMITER $$
CREATE FUNCTION fn_composite_risk(p_email_id INT)
RETURNS DECIMAL(5,2)
READS SQL DATA
DETERMINISTIC
BEGIN
    DECLARE v_domain_risk  DECIMAL(5,2) DEFAULT 0;
    DECLARE v_ip_risk      DECIMAL(5,2) DEFAULT 0;
    DECLARE v_url_count    INT DEFAULT 0;
    DECLARE v_spf_fail     INT DEFAULT 0;
    DECLARE v_composite    DECIMAL(5,2);

    SELECT COALESCE(d.risk_score, 0) INTO v_domain_risk
    FROM   EMAILS e LEFT JOIN DOMAINS d ON e.domain_id = d.domain_id
    WHERE  e.email_id = p_email_id;

    SELECT COALESCE(ip.risk_score, 0) INTO v_ip_risk
    FROM   EMAILS e LEFT JOIN IP_ADDRESSES ip ON e.ip_id = ip.ip_id
    WHERE  e.email_id = p_email_id;

    SELECT COALESCE(CAST(feature_value AS UNSIGNED), 0) INTO v_url_count
    FROM   EMAIL_FEATURES
    WHERE  email_id = p_email_id AND feature_type_id = 1;

    SELECT COALESCE(CAST(feature_value AS UNSIGNED), 0) INTO v_spf_fail
    FROM   EMAIL_FEATURES
    WHERE  email_id = p_email_id AND feature_type_id = 3;

    -- Weighted composite: 50% domain risk + 30% IP risk + URL/SPF bonus
    SET v_composite = (v_domain_risk * 0.50)
                    + (v_ip_risk    * 0.30)
                    + (v_url_count  * 1.50)
                    + (v_spf_fail   * 5.00);

    RETURN LEAST(v_composite, 100.00);
END$$
DELIMITER ;

-- Usage:
SELECT email_id, sender_email,
       fn_composite_risk(email_id) AS composite_risk_score
FROM   EMAILS
ORDER BY composite_risk_score DESC;

DELIMITER $$
CREATE FUNCTION fn_is_sender_blacklisted(p_email_id INT)
RETURNS VARCHAR(3)
READS SQL DATA
DETERMINISTIC
BEGIN
    DECLARE v_flag CHAR(1) DEFAULT 'N';

    SELECT d.is_blacklisted INTO v_flag
    FROM   EMAILS   e
    JOIN   DOMAINS  d ON e.domain_id = d.domain_id
    WHERE  e.email_id = p_email_id;

    IF v_flag = 'Y' THEN
        RETURN 'YES';
    ELSE
        RETURN 'NO';
    END IF;
END$$
DELIMITER ;

-- Usage:
SELECT email_id, sender_email,
       fn_is_sender_blacklisted(email_id) AS is_blacklisted
FROM   EMAILS;

DELIMITER $$
CREATE TRIGGER trg_auto_blacklist_domain
AFTER INSERT ON LABELS
FOR EACH ROW
BEGIN
    DECLARE v_domain_id INT;

    IF NEW.risk_score >= 90 THEN
        SELECT domain_id INTO v_domain_id
        FROM   EMAILS WHERE email_id = NEW.email_id;

        UPDATE DOMAINS
        SET    is_blacklisted = 'Y',
               last_updated   = CURRENT_DATE
        WHERE  domain_id      = v_domain_id
          AND  is_blacklisted = 'N';
    END IF;
END$$
DELIMITER ;

DELIMITER $$
CREATE TRIGGER trg_log_blacklisted_domain
AFTER UPDATE ON DOMAINS
FOR EACH ROW
BEGIN
    IF OLD.is_blacklisted = 'N' AND NEW.is_blacklisted = 'Y' THEN
        INSERT INTO BLACKLIST (entity_type, entity_value, added_date,
                               reason, added_by, active_flag)
        VALUES ('Domain', NEW.domain_name, CURRENT_DATE,
                'Auto-blacklisted due to high risk score threshold breach.',
                1,   -- System Administrator user_id = 1
                'Y');
    END IF;
END$$
DELIMITER ;

DELIMITER $$
CREATE TRIGGER trg_prevent_active_blacklist_delete
BEFORE DELETE ON BLACKLIST
FOR EACH ROW
BEGIN
    IF OLD.active_flag = 'Y' THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Cannot delete an active blacklist entry.
                            Set active_flag to N first.';
    END IF;
END$$
DELIMITER ;

DELIMITER $$
CREATE TRIGGER trg_validate_classification
BEFORE INSERT ON LABELS
FOR EACH ROW
BEGIN
    IF NEW.classification NOT IN ('Phishing', 'Legitimate') THEN
        SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'Invalid classification. Allowed: Phishing, Legitimate.';
    END IF;
END$$
DELIMITER ;

DELIMITER $$
CREATE PROCEDURE sp_process_pending_reports()
BEGIN
    DECLARE v_done        INT DEFAULT 0;
    DECLARE v_report_id   INT;
    DECLARE v_email_id    INT;
    DECLARE v_domain_id   INT;
    DECLARE v_processed   INT DEFAULT 0;

    DECLARE cur_reports CURSOR FOR
        SELECT report_id, email_id
        FROM   USER_REPORTS
        WHERE  status = 'Pending';

    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_done = 1;

    OPEN cur_reports;

    read_loop: LOOP
        FETCH cur_reports INTO v_report_id, v_email_id;
        IF v_done = 1 THEN
            LEAVE read_loop;
        END IF;

        -- Get the domain for this email
        SELECT domain_id INTO v_domain_id
        FROM   EMAILS WHERE email_id = v_email_id;

        -- Increment domain risk score by 2 per pending report (capped at 100)
        UPDATE DOMAINS
        SET    risk_score   = LEAST(risk_score + 2.00, 100.00),
               last_updated = CURRENT_DATE
        WHERE  domain_id = v_domain_id;

        -- Mark report as Reviewed
        UPDATE USER_REPORTS
        SET    status = 'Reviewed'
        WHERE  report_id = v_report_id;

        SET v_processed = v_processed + 1;
    END LOOP;

    CLOSE cur_reports;

    SELECT CONCAT(v_processed, ' pending reports processed.') AS summary;
END$$
DELIMITER ;

-- Usage:
CALL sp_process_pending_reports();

DELIMITER $$
CREATE PROCEDURE sp_domain_risk_report()
BEGIN
    DECLARE v_done        INT DEFAULT 0;
    DECLARE v_domain_id   INT;
    DECLARE v_domain_name VARCHAR(255);
    DECLARE v_risk_score  DECIMAL(5,2);
    DECLARE v_email_count INT;

    DECLARE cur_domains CURSOR FOR
        SELECT domain_id, domain_name, risk_score FROM DOMAINS
        ORDER BY risk_score DESC;

    DECLARE CONTINUE HANDLER FOR NOT FOUND SET v_done = 1;

    -- Temporary results table
    CREATE TEMPORARY TABLE IF NOT EXISTS tmp_domain_report (
        domain_name  VARCHAR(255),
        risk_score   DECIMAL(5,2),
        email_count  INT,
        risk_category VARCHAR(20)
    );
    TRUNCATE TABLE tmp_domain_report;

    OPEN cur_domains;

    domain_loop: LOOP
        FETCH cur_domains INTO v_domain_id, v_domain_name, v_risk_score;
        IF v_done = 1 THEN LEAVE domain_loop; END IF;

        SELECT COUNT(*) INTO v_email_count
        FROM   EMAILS WHERE domain_id = v_domain_id;

        INSERT INTO tmp_domain_report
        VALUES (
            v_domain_name,
            v_risk_score,
            v_email_count,
            CASE
                WHEN v_risk_score >= 80 THEN 'HIGH'
                WHEN v_risk_score >= 40 THEN 'MEDIUM'
                ELSE 'LOW'
            END
        );
    END LOOP;

    CLOSE cur_domains;

    SELECT * FROM tmp_domain_report;
END$$
DELIMITER ;

-- Usage:
CALL sp_domain_risk_report();


show tables;

SELECT * FROM vw_phishing_summary;

SELECT email_id, sender_email, fn_composite_risk(email_id) AS risk 
FROM EMAILS ORDER BY risk DESC;

CALL sp_domain_risk_report();

INSERT INTO LABELS (email_id, classification, risk_score, labeled_by, labeled_date)
VALUES (3, 'Phishing', 95.00, 2, CURRENT_DATE);

SELECT domain_name, is_blacklisted FROM DOMAINS WHERE domain_id = 3;

