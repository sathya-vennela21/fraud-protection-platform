-- Run only against an isolated test database after migration 001.
-- Uses a temporary (transaction-rolled-back) test role and synthetic reports.
BEGIN;
CREATE ROLE fraud_day1_test_role NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA fraud TO fraud_day1_test_role;
GRANT EXECUTE ON FUNCTION fraud.current_owner() TO fraud_day1_test_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA fraud TO fraud_day1_test_role;
SET LOCAL ROLE fraud_day1_test_role;
SET LOCAL app.owner_id = '00000000-0000-4000-8000-000000000001';

INSERT INTO fraud.events (owner_id,event_id,event_type,source,occurred_at,occurrence_offset,collection_method,consent_to_store)
VALUES
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000011','web','{"channel":"web","url":"https://rental.example","entry_point":"browser"}','2026-12-20T04:30:00Z','+0530','synthetic_fixture',true),
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000012','sms','{"channel":"sms","sender_id":"+12025550101","links":["https://rental.example"]}','2026-12-20T04:38:00Z','+0530','synthetic_fixture',true),
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000013','call','{"channel":"call","caller_number":"+12025550101"}','2026-12-20T04:35:00Z','+0530','synthetic_fixture',true),
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000014','email','{"channel":"email","sender_email":"support@rental.example"}','2026-12-20T04:33:00Z','+0530','synthetic_fixture',true),
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000015','transaction','{"channel":"transaction","merchant":"Demo Merchant","amount_minor":150000,"currency":"INR"}','2026-12-20T04:42:00Z','+0530','synthetic_fixture',true),
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000016','notification','{"channel":"notification","package_name":"example.demo"}','2026-12-20T04:40:00Z','+0530','synthetic_fixture',true);

INSERT INTO fraud.network_observations (owner_id,event_id,ordinal,role,ip,port,protocol,origin)
VALUES ('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000011',0,'website_host','192.0.2.12',443,'https','synthetic_fixture'),
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000014',0,'mail_relay','2001:db8::5',NULL,'smtp','synthetic_fixture');
INSERT INTO fraud.indicators (owner_id,event_id,ordinal,kind,value,field_path,provenance)
VALUES
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000011',0,'domain','rental.example','source.url','derived_from_report'),
('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000012',0,'domain','rental.example','source.links[0]','derived_from_report');

DO $$
BEGIN
  IF (SELECT COUNT(*) FROM fraud.events) <> 6 THEN RAISE EXCEPTION 'Expected six channels'; END IF;
  IF (SELECT COUNT(*) FROM fraud.indicators WHERE kind='domain' AND value='rental.example') <> 2 THEN
    RAISE EXCEPTION 'Expected two observations, not a declared incident'; END IF;
  IF EXISTS(SELECT 1 FROM fraud.events WHERE risk_score IS NOT NULL OR incident_id IS NOT NULL) THEN
    RAISE EXCEPTION 'Day 1 cannot assign verdicts'; END IF;
  -- An invalid port must fail.
  BEGIN
    UPDATE fraud.network_observations SET port=70000 WHERE ordinal=0;
    RAISE EXCEPTION 'Invalid port was accepted';
  EXCEPTION WHEN check_violation THEN NULL; END;
  -- A network subnet is not a host observation.
  BEGIN
    UPDATE fraud.network_observations SET ip='192.0.2.0/24' WHERE ordinal=0;
    RAISE EXCEPTION 'Subnet accepted as a host';
  EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN
    UPDATE fraud.events SET source='{"channel":"call"}' WHERE event_type='web';
    RAISE EXCEPTION 'Mismatched source channel accepted';
  EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN
    UPDATE fraud.events SET consent_to_store=false WHERE event_type='web';
    RAISE EXCEPTION 'Missing consent accepted';
  EXCEPTION WHEN check_violation THEN NULL; END;
  BEGIN
    UPDATE fraud.events SET risk_score=90 WHERE event_type='web';
    RAISE EXCEPTION 'Risk score accepted on Day 1';
  EXCEPTION WHEN check_violation THEN NULL; END;
END $$;

SET LOCAL app.owner_id = '00000000-0000-4000-8000-000000000002';
DO $$
BEGIN
  IF EXISTS(SELECT 1 FROM fraud.events) OR EXISTS(SELECT 1 FROM fraud.indicators)
     OR EXISTS(SELECT 1 FROM fraud.network_observations) THEN RAISE EXCEPTION 'Cross-owner data exposure'; END IF;
  BEGIN
    INSERT INTO fraud.indicators(owner_id,event_id,ordinal,kind,value,field_path,provenance)
    VALUES ('00000000-0000-4000-8000-000000000002','00000000-0000-4000-8000-000000000011',1,'domain','rental.example','source.url','reported');
    RAISE EXCEPTION 'Cross-owner child reference accepted';
  EXCEPTION WHEN foreign_key_violation THEN NULL; END;
  BEGIN
    INSERT INTO fraud.events(owner_id,event_id,event_type,source,occurred_at,occurrence_offset,collection_method,consent_to_store)
    VALUES ('00000000-0000-4000-8000-000000000001','00000000-0000-4000-8000-000000000019','web','{"channel":"web"}',now(),'+0000','synthetic_fixture',true);
    RAISE EXCEPTION 'Cross-owner insert accepted';
  EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
SET LOCAL app.owner_id = '';
DO $$ BEGIN
  IF EXISTS(SELECT 1 FROM fraud.events) THEN RAISE EXCEPTION 'Missing scope exposed events'; END IF;
END $$;

SET LOCAL app.owner_id = '00000000-0000-4000-8000-000000000001';
DELETE FROM fraud.events WHERE event_id='00000000-0000-4000-8000-000000000011';
DO $$ BEGIN
  IF EXISTS(SELECT 1 FROM fraud.indicators WHERE event_id='00000000-0000-4000-8000-000000000011')
     OR EXISTS(SELECT 1 FROM fraud.network_observations WHERE event_id='00000000-0000-4000-8000-000000000011') THEN
    RAISE EXCEPTION 'Cascade delete did not remove child rows'; END IF;
END $$;
RESET ROLE;
ROLLBACK;
