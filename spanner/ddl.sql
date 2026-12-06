-- Polyglot SOC: Spanner (Enterprise edition) schema for database `polyglot` (design §9.1).
-- Case store (tenant-partitioned), translation cache, ThreatGraph, database roles.
-- Apply with: gcloud spanner databases ddl update polyglot --instance=bi-spanner --ddl-file=spanner/ddl.sql
-- (not run by this kit; offline tests only parse this file).

-- §9.1.1 Case store
CREATE TABLE Tenants (
  TenantId       STRING(36) NOT NULL,
  DisplayName    STRING(MAX),
  HomeGeo        STRING(16),            -- ksa | jp | de | latam
  ResidencyTier  STRING(16),
  Languages      ARRAY<STRING(8)>
) PRIMARY KEY (TenantId);

CREATE TABLE Cases (
  TenantId         STRING(36) NOT NULL,
  CaseId           STRING(36) NOT NULL,
  Severity         STRING(8),
  Status           STRING(16),
  SourceLang       STRING(8),
  Title            STRING(MAX),
  Narrative        STRING(MAX),
  MitreTechniques  ARRAY<STRING(16)>,
  UpdatedAt        TIMESTAMP OPTIONS (allow_commit_timestamp = true)
) PRIMARY KEY (TenantId, CaseId),
  INTERLEAVE IN PARENT Tenants ON DELETE CASCADE;

CREATE TABLE CaseTranslations (
  TenantId         STRING(36) NOT NULL,
  CaseId           STRING(36) NOT NULL,
  Lang             STRING(8) NOT NULL,
  Title            STRING(MAX),
  Narrative        STRING(MAX),
  Engine           STRING(32),
  GlossaryVersion  STRING(16),
  QaScore          FLOAT64,
  ReviewState      STRING(16),          -- ok | review | reviewed
  CreatedAt        TIMESTAMP OPTIONS (allow_commit_timestamp = true),
  NarrativeTokens  TOKENLIST AS (TOKENIZE_FULLTEXT(Narrative)) HIDDEN
) PRIMARY KEY (TenantId, CaseId, Lang),
  INTERLEAVE IN PARENT Cases ON DELETE CASCADE;

CREATE SEARCH INDEX CaseTranslationsFts ON CaseTranslations(NarrativeTokens);

CREATE TABLE AnalystPrefs (
  TenantId      STRING(36) NOT NULL,
  AnalystId     STRING(64) NOT NULL,
  UiLang        STRING(8),
  Rtl           BOOL,
  ShowOriginal  BOOL
) PRIMARY KEY (TenantId, AnalystId),
  INTERLEAVE IN PARENT Tenants ON DELETE CASCADE;   -- a row = the analyst may act for this tenant

CREATE INDEX AnalystPrefsByAnalyst ON AnalystPrefs(AnalystId);   -- identity → allowed tenant set

CREATE TABLE TranslationCache (
  SourceHash       STRING(64) NOT NULL,   -- SHA-256 of masked source text
  TargetLang       STRING(8)  NOT NULL,
  Engine           STRING(32) NOT NULL,
  GlossaryVersion  STRING(16) NOT NULL,
  Text             STRING(MAX),
  CreatedAt        TIMESTAMP NOT NULL OPTIONS (allow_commit_timestamp = true)
) PRIMARY KEY (SourceHash, TargetLang, Engine, GlossaryVersion),
  ROW DELETION POLICY (OLDER_THAN(CreatedAt, INTERVAL 90 DAY));

ALTER DATABASE polyglot SET OPTIONS (version_retention_period = '7d');   -- point-in-time recovery window

-- §9.1.2 ThreatGraph (shared intel)
CREATE TABLE IntelItems (
  IntelId       STRING(36) NOT NULL,
  SourceUri     STRING(MAX),
  SourceLang    STRING(8),
  Original      STRING(MAX),
  PivotEn       STRING(MAX),
  MaVerdict     STRING(16),
  MaLangTested  BOOL,
  Confidence    FLOAT64,
  Embedding     ARRAY<FLOAT32>(vector_length=>768),
  IngestedAt    TIMESTAMP OPTIONS (allow_commit_timestamp = true),
  PivotTokens   TOKENLIST AS (TOKENIZE_FULLTEXT(PivotEn)) HIDDEN
) PRIMARY KEY (IntelId);
CREATE SEARCH INDEX IntelFts ON IntelItems(PivotTokens);
-- < 10k rows in the POC: exact COSINE_DISTANCE is preferred; the ANN index is created for the production path
CREATE VECTOR INDEX IntelEmbIdx ON IntelItems(Embedding) WHERE Embedding IS NOT NULL OPTIONS (distance_type = 'COSINE');

CREATE TABLE Indicators   (IndicatorId STRING(64) NOT NULL, Type STRING(8), ValueNorm STRING(MAX), FirstSeen TIMESTAMP) PRIMARY KEY (IndicatorId);
CREATE TABLE ThreatActors (ActorId STRING(36) NOT NULL, Aliases ARRAY<STRING(MAX)>) PRIMARY KEY (ActorId);
CREATE TABLE Malware      (MalwareId STRING(36) NOT NULL, Family STRING(MAX), Aliases ARRAY<STRING(MAX)>) PRIMARY KEY (MalwareId);
CREATE TABLE Techniques   (TechniqueId STRING(16) NOT NULL, NameEn STRING(MAX), Tactic STRING(32)) PRIMARY KEY (TechniqueId);

CREATE TABLE IntelMentionsIoc   (IntelId STRING(36) NOT NULL, IndicatorId STRING(64) NOT NULL, SpanStart INT64, SpanEnd INT64)
  PRIMARY KEY (IntelId, IndicatorId), INTERLEAVE IN PARENT IntelItems ON DELETE CASCADE;
CREATE TABLE IntelMentionsActor (IntelId STRING(36) NOT NULL, ActorId STRING(36) NOT NULL)
  PRIMARY KEY (IntelId, ActorId), INTERLEAVE IN PARENT IntelItems ON DELETE CASCADE;
CREATE TABLE ActorUsesMalware   (ActorId STRING(36) NOT NULL, MalwareId STRING(36) NOT NULL)
  PRIMARY KEY (ActorId, MalwareId), INTERLEAVE IN PARENT ThreatActors ON DELETE CASCADE;
CREATE TABLE ActorUsesTechnique (ActorId STRING(36) NOT NULL, TechniqueId STRING(16) NOT NULL)
  PRIMARY KEY (ActorId, TechniqueId), INTERLEAVE IN PARENT ThreatActors ON DELETE CASCADE;
CREATE TABLE IndicatorIndicates (IndicatorId STRING(64) NOT NULL, MalwareId STRING(36) NOT NULL)
  PRIMARY KEY (IndicatorId, MalwareId), INTERLEAVE IN PARENT Indicators ON DELETE CASCADE;
CREATE TABLE IndicatorSeenInCase (IndicatorId STRING(64) NOT NULL, TenantId STRING(36) NOT NULL, CaseId STRING(36) NOT NULL, SeenAt TIMESTAMP)
  PRIMARY KEY (IndicatorId, TenantId, CaseId), INTERLEAVE IN PARENT Indicators ON DELETE CASCADE;

CREATE PROPERTY GRAPH ThreatGraph
  NODE TABLES (
    IntelItems   KEY (IntelId)     LABEL IntelItem,
    Indicators   KEY (IndicatorId) LABEL Indicator,
    ThreatActors KEY (ActorId)     LABEL ThreatActor,
    Malware      KEY (MalwareId)   LABEL Malware,
    Techniques   KEY (TechniqueId) LABEL Technique,
    Cases AS CaseNode KEY (TenantId, CaseId) LABEL TenantCase
  )
  EDGE TABLES (
    IntelMentionsIoc
      SOURCE KEY (IntelId) REFERENCES IntelItems (IntelId)
      DESTINATION KEY (IndicatorId) REFERENCES Indicators (IndicatorId) LABEL MENTIONS_IOC,
    IntelMentionsActor
      SOURCE KEY (IntelId) REFERENCES IntelItems (IntelId)
      DESTINATION KEY (ActorId) REFERENCES ThreatActors (ActorId) LABEL MENTIONS_ACTOR,
    ActorUsesMalware
      SOURCE KEY (ActorId) REFERENCES ThreatActors (ActorId)
      DESTINATION KEY (MalwareId) REFERENCES Malware (MalwareId) LABEL USES_MALWARE,
    ActorUsesTechnique
      SOURCE KEY (ActorId) REFERENCES ThreatActors (ActorId)
      DESTINATION KEY (TechniqueId) REFERENCES Techniques (TechniqueId) LABEL USES_TECHNIQUE,
    IndicatorIndicates
      SOURCE KEY (IndicatorId) REFERENCES Indicators (IndicatorId)
      DESTINATION KEY (MalwareId) REFERENCES Malware (MalwareId) LABEL INDICATES,
    IndicatorSeenInCase
      SOURCE KEY (IndicatorId) REFERENCES Indicators (IndicatorId)
      DESTINATION KEY (TenantId, CaseId) REFERENCES CaseNode (TenantId, CaseId) LABEL SEEN_IN_CASE
  );

-- §9.1.3 Database roles (fine-grained access control)
CREATE ROLE pg_intel_writer;
GRANT SELECT, INSERT, UPDATE ON TABLE IntelItems, Indicators, ThreatActors, Malware, Techniques,
  IntelMentionsIoc, IntelMentionsActor, ActorUsesMalware, ActorUsesTechnique, IndicatorIndicates TO ROLE pg_intel_writer;

CREATE ROLE pg_translator;
GRANT SELECT, INSERT, UPDATE ON TABLE TranslationCache, CaseTranslations TO ROLE pg_translator;
GRANT SELECT ON TABLE Cases, Tenants TO ROLE pg_translator;

CREATE ROLE pg_case_writer;
GRANT SELECT, INSERT, UPDATE ON TABLE Cases, IndicatorSeenInCase TO ROLE pg_case_writer;
GRANT SELECT ON TABLE Tenants, Indicators TO ROLE pg_case_writer;

CREATE ROLE pg_console;
GRANT SELECT ON TABLE Tenants, Cases, CaseTranslations, IntelItems, Indicators, ThreatActors, Malware, Techniques,
  IntelMentionsIoc, IntelMentionsActor, ActorUsesMalware, ActorUsesTechnique TO ROLE pg_console;   -- intel page graph view
GRANT SELECT ON TABLE AnalystPrefs TO ROLE pg_console;
GRANT UPDATE(UiLang, Rtl, ShowOriginal) ON TABLE AnalystPrefs TO ROLE pg_console;   -- no INSERT: membership rows come from CI

CREATE ROLE pg_agent_reader;
GRANT SELECT ON TABLE Cases, CaseTranslations, IntelItems, Indicators, ThreatActors, Malware, Techniques,
  IntelMentionsIoc, IntelMentionsActor, ActorUsesMalware, ActorUsesTechnique, IndicatorIndicates, IndicatorSeenInCase TO ROLE pg_agent_reader;
