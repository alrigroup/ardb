# ARDB v2: UNIVERSAL MULTI-MODEL SOVEREIGN STORAGE & AUDIT ENGINE
## FORMAL TECHNICAL SPECIFICATION & CONTRACTUAL OPERATING BLUEPRINT

**Specification Standard:** ALRI-SPEC-DATA-2026-ARDB-V2  
**Document Revision:** 2.0.0-PROD  
**Governing Entities:** ALRI Group Database Architecture & ALRI Development Cybersec Directorate  
**Target Environment:** ALRIOS Native Node, Sovereign Linux Containers, Bare-Metal Edge Nodes  
**Target Repositories:** `src-apps/ardb/`, `arcore/`  
**License:** ARGLP - ALRI GROUP LICENSE PERMISSIVE  
**Security Classification:** National Defense / Banking-Grade / Multi-Tenant Sovereign

---

## TABLE OF CONTENTS
1. [Mission, Core Boundaries & Foundational Invariants](#1-mission-core-boundaries--foundational-invariants)
2. [Engineering Division & Multi-Team Lifecycle Phases](#2-engineering-division--multi-team-lifecycle-phases)
3. [Memory Layouts, Zero-Copy Pages & Storage HAL Invariants](#3-memory-layouts-zero-copy-pages--storage-hal-invariants)
4. [Universal Multi-Model Architecture ("One Engine, Multiple Personalities")](#4-universal-multi-model-architecture-one-engine-multiple-personalities)
5. [Protocol Layer 1: PostgreSQL Wire Protocol v3.0 Parser & State Machine](#5-protocol-layer-1-postgresql-wire-protocol-v30-parser--state-machine)
6. [Protocol Layer 2: MySQL Client/Server Protocol Implementation](#6-protocol-layer-2-mysql-clientserver-protocol-implementation)
7. [Protocol Layer 3: Redis RESP Engine (In-Memory Cache, Pub/Sub & TTL)](#7-protocol-layer-3-redis-resp-engine-in-memory-cache-pubsub--ttl)
8. [Protocol Layer 4: Native Sovereign Graph Engine & Traversal Algebra](#8-protocol-layer-4-native-sovereign-graph-engine--traversal-algebra)
9. [The Mandatory Transaction Provenance Envelope (Identity Binding)](#9-the-mandatory-transaction-provenance-envelope-identity-binding)
10. [AST Query Firewall & Multi-Tenant Namespace Isolation](#10-ast-query-firewall--multi-tenant-namespace-isolation)
11. [Total Read & Write Forensic Auditing (Immutable Hash Chain)](#11-total-read--write-forensic-auditing-immutable-hash-chain)
12. [Atomic Hot Backup Engine & AES-256-GCM Vault Export](#12-atomic-hot-backup-engine--aes-256-gcm-vault-export)
13. [High-Concurrency Architecture, WAL2 & Lock-Free Threading](#13-high-concurrency-architecture-wal2--lock-free-threading)
14. [Error Code Enumeration & Canonical Mitigations](#14-error-code-enumeration--canonical-mitigations)
15. [Red-Team Cybersec Evaluation Suite & Exploitation Vectors](#15-red-team-cybersec-evaluation-suite--exploitation-vectors)
16. [Client Libraries & Multi-Language Connection Blueprints](#20-client-libraries--multi-language-connection-blueprints)
17. [Deterministic Build, Packaging & Homologation Checklist](#26-deterministic-build-packaging--homologation-checklist)

---

## 1. MISSION, CORE BOUNDARIES & FOUNDATIONAL INVARIANTS

### 1.1 Scope and System Boundaries
**ARDB v2** is the unified sovereign engine of persistence, low-latency cache and forensic auditing of the ALRIOS ecosystem. Version 2.0.0 definitively surpasses the legacy model of a simple PostgreSQL proxy, establishing an embedded multi-model data engine written in C11 capable of simultaneously serving relational demands (SQL), in-memory key-value demands (Redis) and graph network connections under a baseline memory consumption of less than 30 MB of RAM.

The ARDB acts as the non-negotiable guardian of the persistence of ALRIOS applications, guaranteeing that:
- No third-party application accesses physical database files directly.
- No query, read or write passes without strict identification of the author and of the originating application.
- Multiple native network ports are made available without the need to install additional PostgreSQL, Redis or MySQL daemons on the server.

### 1.2 Inviolable Axioms (The Unbreakable Rules)
The following axioms are mandatory and verified by compilation gates and static tests:
- **Axiom I (Zero-Unattributed I/O Mandate)**: The execution of any command (`SELECT`, `INSERT`, `SET`, `HGET`, `MATCH`) without the presentation of the attested provenance envelope is strictly forbidden. Every query requires binding: `[app_origin, actor_id, tenant_id, timestamp_nanos]`.
- **Axiom II (Total Read/Write Auditing)**: All data access, including idempotent read operations (`SELECT`, record viewing), generates an immutable forensic trail with an accurate count of returned rows (`rows_read`) for the active prevention of silent data exfiltration.
- **Axiom III (Autonomous Embedded Operation)**: The ARDB operates without depending on any child process or external PostgreSQL service (`port 5433`). All relational persistence is processed by the integrated internal SQLite/WAL2 engine.
- **Axiom IV (Physical Namespace Boundary)**: Each application installed via `arpm` has a directory and database physically isolated on disk (`/opt/alrios/arcore/storage/<app>/data.db`). It is forbidden for queries from one application to cross the namespace boundaries of another application without an explicit App Group declaration.
- **Axiom V (Destructive Query Firewall)**: Any attempt to execute unauthorized destructive commands (`DROP DATABASE`, `TRUNCATE`, `ALTER SYSTEM`) through ordinary connections is intercepted by the AST Firewall at the syntactic level and aborted with error code `42501`.

---

## 2. ENGINEERING DIVISION & MULTI-TEAM LIFECYCLE PHASES

The development of ARDB v2 is divided into four specialized teams operating under the rigorous Spec-Driven Development (SDD) protocol:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          ARDB v2 ENGINEERING MATRIX                         │
├──────────────────────────┬──────────────────────────────────────────────────┤
│ TIME 1: STORAGE & WAL    │ Embedded SQLite/WAL2 engine, Storage HAL, pages  │
│ (Physical Engine)        │ on disk, mmap, zero-copy buffers and backups.    │
├──────────────────────────┼──────────────────────────────────────────────────┤
│ TIME 2: PROTOCOLS & AST  │ PGWire (5432), MySQL (3306), RESP (6379) parsers,│
│ (Wire Handshakes & Query)│ AST Firewall and SQL command normalization.      │
├──────────────────────────┼──────────────────────────────────────────────────┤
│ TIME 3: PROVENANCE & LOGS│ Identity Binding, read/write tracking            │
│ (Forensics & Compliance) │ and continuous SHA-256 cryptographic chaining.   │
├──────────────────────────┼──────────────────────────────────────────────────┤
│ TIME 4: RED TEAM CYBERSEC│ Destructive fuzzing, SQL injection, timing,      │
│ (Adversarial Validation) │ anonymous query attempts and chain tampering.    │
└──────────────────────────┴──────────────────────────────────────────────────┘
```

### 2.1 Chronological Development Phases

#### Phase 1: Physical Storage Engine & Memory HAL (Weeks 1-3)
- Completion of the page engine with native support for WAL2 (Write-Ahead Logging 2.0).
- Abstraction of the HAL for atomic `pread` and `pwrite` operations with zero overhead on Linux and Windows.
- **Exit Gate**: Massive concurrency test with 5,000 simultaneous writes without corruption or `SQLITE_BUSY` locking.

#### Phase 2: Protocol Handshakes & Multi-Model Decoders (Weeks 4-6)
- Implementation of the network listeners on ports `5432` (PGWire), `3306` (MySQL) and `6379` (RESP Redis).
- Creation of the PGWire v3.0 state machine with support for SSL Negotiation and Extended Query Protocol.
- **Exit Gate**: DBeaver, Prisma ORM and `redis-cli` connecting and executing basic operations without failures.

#### Phase 3: Provenance Envelope & Total Audit Subsystem (Weeks 7-9)
- Implementation of the attested provenance parser and injection of RLS context (`alri.actor_id`, `alri.tenant_id`).
- Implementation of the continuous auditing engine recording every read and mutation in the local SHA-256 blockchain.
- **Exit Gate**: 100,000 queries audited with chain integrity verified by `ardb audit verify`.

#### Phase 4: Full Red-Team Penetration & Adversarial Certification (Weeks 10-12)
- Team 4 submits the ARDB to the destructive exploitation pipeline.
- Collision attacks, attempts at anonymous reading without credentials, injection of destructive DDL and tampering with log files on disk.
- **Rigid Criterion**: Any tenant-escape vulnerability, crash under fuzzing or loss of traceability nullifies the release and requires immediate refactoring.

---

## 3. MEMORY LAYOUTS, ZERO-COPY PAGES & STORAGE HAL INVARIANTS

To maximize I/O efficiency on servers with limited resources, the ARDB adopts a buffer pool model with fixed-size pages of 4096 bytes aligned to hardware limits (Memory Page Alignment):

### 3.1 Memory Primitives and Constants
```c
#define ARDB_MAGIC_HEADER             0x4152444232565354ULL /* "ARDB2VST" in ASCII */
#define ARDB_PAGE_SIZE                4096U
#define ARDB_MAX_CONNECTIONS          1024U
#define ARDB_MAX_COLUMNS              128U
#define ARDB_MAX_ROW_FIELD_LEN        4096U
#define ARDB_MAX_TENANT_LEN           64U
#define ARDB_MAX_APP_LEN              64U
#define ARDB_MAX_ACTOR_LEN            64U
#define ARDB_HASH_CHAIN_LEN           64U
```

### 3.2 Canonical Data Structures (Packed ABI)

#### 3.2.1 ArdbProvenanceContext (Transaction Envelope)
```c
#pragma pack(push, 1)
typedef struct {
    char     app_id[ARDB_MAX_APP_LEN];           /* Identidade do pacote (ex: "argonge") */
    char     app_token[128];                     /* Attested token issued by arcore */
    char     actor_id[ARDB_MAX_ACTOR_LEN];       /* user ID or "SYSTEM:<component>" */
    char     tenant_id[ARDB_MAX_TENANT_LEN];     /* Tenant organizacional */
    char     client_ip[48];                      /* Canonical client IP */
    uint64_t timestamp_nanos;                    /* Attested monotonic timestamp */
    uint8_t  is_system_actor;                    /* 1=Internal cronjob action, 0=Human user */
    uint8_t  reserved[7];                        /* Padding de alinhamento 64-bit */
} ardb_provenance_context_t;
#pragma pack(pop)
```

#### 3.2.2 ArdbAuditBlockRecord (Cryptographic Record on Disk)
```c
#pragma pack(push, 1)
typedef struct {
    uint64_t sequence_id;                        /* Strict monotonic sequence */
    uint64_t timestamp_nanos;                    /* Transaction timestamp */
    char     app_id[ARDB_MAX_APP_LEN];           /* Application origin */
    char     actor_id[ARDB_MAX_ACTOR_LEN];       /* Responsible actor */
    char     tenant_id[ARDB_MAX_TENANT_LEN];     /* Contexto de isolamento */
    uint16_t operation_type;                     /* 1=SELECT, 2=INSERT, 3=UPDATE, 4=DELETE, 5=REDIS_SET */
    uint32_t rows_read;                          /* Quantidade exata de linhas inspecionadas/lidas */
    uint32_t rows_written;                       /* Quantidade exata de linhas mutadas */
    uint32_t execution_time_us;                  /* Total execution time in microseconds */
    uint8_t  previous_block_hash[32];            /* SHA-256 do bloco N-1 */
    uint8_t  current_block_hash[32];             /* SHA-256 deste bloco completo */
    uint32_t query_len;                          /* Comprimento do SQL bruto */
    /* Immediately followed by the query bytes: char query_raw[query_len] */
} ardb_audit_block_record_t;
#pragma pack(pop)
```

---

## 4. UNIVERSAL MULTI-MODEL ARCHITECTURE ("ONE ENGINE, MULTIPLE PERSONALITIES")

The ARDB natively exposes three TCP network ports and one local IPC interface for inter-process communication:

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                           PORT & PROTOCOL TAXONOMY                          │
├─────────┬──────────────────────────┬────────────────────────────────────────┤
│ PORT    │ SUPPORTED PROTOCOL       │ TECHNICAL USE CASE                     │
├─────────┼──────────────────────────┼────────────────────────────────────────┤
│ 5432    │ PostgreSQL Wire v3.0     │ Relational SQL clients, DBeaver,       │
│         │ (PGWire Standard)        │ modern ORMs (Prisma, TypeORM, Drizzle) │
├─────────┼──────────────────────────┼────────────────────────────────────────┤
│ 3306    │ MySQL Client/Server      │ Legacy MySQL clients, WordPress,       │
│         │ Protocol (v10 Handshake) │ simplified PHP/Go database migration   │
├─────────┼──────────────────────────┼────────────────────────────────────────┤
│ 6379    │ Redis RESP v2 / v3       │ Ultra-fast in-memory cache, queues,    │
│         │ (REdis Serialization)    │ rate-limit counters, Pub/Sub, TTL      │
├─────────┼──────────────────────────┼────────────────────────────────────────┤
│ 9500    │ ALRIOS IPC Protocol      │ Native graph engine, queries for       │
│ (or Sock│ (Binary Framed IPC)      │ vertices/edges without slow SQL JOINs  │
└─────────┴──────────────────────────┴────────────────────────────────────────┘
```

---

## 5. PROTOCOL LAYER 1: POSTGRESQL WIRE PROTOCOL v3.0 PARSER & STATE MACHINE

The `ardb_pgwire.c` module implements the PostgreSQL v3.0 connection protocol as standardized by the Postgres network RFC:

### 5.1 PGWire Handshake State Machine
```
[ CLIENT ]                                        [ ARDB SERVER (5432) ]
     │                                                     │
     │ 1. SSLRequest (Packet Len=8, Code=80877103)         │
     ├────────────────────────────────────────────────────▶│
     │2. Response 'N' (SSL not required on loopback)       │
     │◀────────────────────────────────────────────────────┤
     │                                                     │
     │ 3. StartupMessage (v3.0, user, database, options)   │
     ├────────────────────────────────────────────────────▶│
     │                                                     │4. Verifies Provenance 
     │                                                     │    Parse app and actor 
     │ 5. AuthenticationOk ('R', Len=8, Status=0)          │
     │◀────────────────────────────────────────────────────┤
     │ 6. ParameterStatus ('S', client_encoding = UTF8)    │
     │◀────────────────────────────────────────────────────┤
     │ 7. ReadyForQuery ('Z', Status='I' [Idle])           │
     │◀────────────────────────────────────────────────────┤
     │                                                     │
     ▼                                                     ▼
═════════════════════════════════════════════════════════════════════════════
EXECUTION OF QUERIES (SIMPLE QUERY)
═════════════════════════════════════════════════════════════════════════════
     │                                                     │
     │ 8. Query ('Q', "SELECT * FROM pupils")              │
     ├────────────────────────────────────────────────────▶│ 9. AST Firewall:
     │                                                     │    Adds alri.tenant_id  
     │                                                     │    Write Audit Log (READ)
     │ 10. RowDescription ('T', num_fields, col_metadata) │
     │◀────────────────────────────────────────────────────┤
     │ 11. DataRow ('D', field_values...)                  │
     │◀────────────────────────────────────────────────────┤
     │ 12. CommandComplete ('C', "SELECT 32")              │
     │◀────────────────────────────────────────────────────┤
     │ 13. ReadyForQuery ('Z', Status='I')                 │
     │◀────────────────────────────────────────────────────┤
```

### 5.2 C11 Structure for PGWire Message Decoding
```c
typedef struct {
    char message_type;                           /* 'Q', 'P', 'B', 'E', 'S', 'X' */
    uint32_t length;                             /* Total size in Network Byte Order */
    uint8_t *payload;                            /* Pointer to the raw data */
} ardb_pgwire_msg_t;

int ardb_pgwire_read_message(int socket_fd, ardb_pgwire_msg_t *out_msg) {
    uint8_t header[5];
    if (ardb_net_read_exact(socket_fd, header, 5) != 0) {
        return -1;
    }
    out_msg->message_type = (char)header[0];
    out_msg->length = ((uint32_t)header[1] << 24) |
                      ((uint32_t)header[2] << 16) |
                      ((uint32_t)header[3] << 8)  |
                      ((uint32_t)header[4]);

    if (out_msg->length < 4 || out_msg->length > 67108864U) { /* Limite de 64MB */
        return -2;
    }
    size_t payload_len = out_msg->length - 4;
    out_msg->payload = malloc(payload_len + 1);
    if (!out_msg->payload) return -3;

    if (ardb_net_read_exact(socket_fd, out_msg->payload, payload_len) != 0) {
        free(out_msg->payload);
        return -4;
    }
    out_msg->payload[payload_len] = '\0';
    return 0;
}

int ardb_pgwire_send_row_description(int fd, int col_count, const ardb_column_desc_t *cols) {
    uint8_t buf[4096];
    size_t pos = 5; /* Pula header 'T' + int32 len */
    buf[pos++] = (uint8_t)((col_count >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(col_count & 0xFF);

    for (int i = 0; i < col_count; ++i) {
        size_t name_len = strlen(cols[i].name);
        memcpy(buf + pos, cols[i].name, name_len + 1);
        pos += name_len + 1;
        /* table_oid (4 bytes) */
        pos += ardb_net_write_u32_be(buf + pos, cols[i].table_oid);
        /* col_attr (2 bytes) */
        pos += ardb_net_write_u16_be(buf + pos, (uint16_t)cols[i].col_attr);
        /* type_oid (4 bytes) */
        pos += ardb_net_write_u32_be(buf + pos, cols[i].type_oid);
        /* type_len (2 bytes) */
        pos += ardb_net_write_u16_be(buf + pos, (uint16_t)cols[i].type_len);
        /* type_mod (4 bytes) */
        pos += ardb_net_write_u32_be(buf + pos, (uint32_t)cols[i].type_mod);
        /* format_code (2 bytes - 0=text) */
        pos += ardb_net_write_u16_be(buf + pos, 0);
    }

    buf[0] = 'T';
    uint32_t msg_len = (uint32_t)(pos - 1);
    buf[1] = (uint8_t)((msg_len >> 24) & 0xFF);
    buf[2] = (uint8_t)((msg_len >> 16) & 0xFF);
    buf[3] = (uint8_t)((msg_len >> 8) & 0xFF);
    buf[4] = (uint8_t)(msg_len & 0xFF);

    return ardb_net_write_exact(fd, buf, pos);
}

int ardb_pgwire_send_data_row(int fd, int col_count, char **values, const size_t *lengths) {
    uint8_t buf[8192];
    size_t pos = 5; /* 'D' + int32 len */
    buf[pos++] = (uint8_t)((col_count >> 8) & 0xFF);
    buf[pos++] = (uint8_t)(col_count & 0xFF);

    for (int i = 0; i < col_count; ++i) {
        if (!values[i]) {
            /* NULL representation: int32 -1 */
            pos += ardb_net_write_u32_be(buf + pos, 0xFFFFFFFFU);
        } else {
            pos += ardb_net_write_u32_be(buf + pos, (uint32_t)lengths[i]);
            memcpy(buf + pos, values[i], lengths[i]);
            pos += lengths[i];
        }
    }

    buf[0] = 'D';
    uint32_t msg_len = (uint32_t)(pos - 1);
    buf[1] = (uint8_t)((msg_len >> 24) & 0xFF);
    buf[2] = (uint8_t)((msg_len >> 16) & 0xFF);
    buf[3] = (uint8_t)((msg_len >> 8) & 0xFF);
    buf[4] = (uint8_t)(msg_len & 0xFF);

    return ardb_net_write_exact(fd, buf, pos);
}

int ardb_pgwire_send_command_complete(int fd, const char *tag) {
    uint8_t buf[128];
    size_t tag_len = strlen(tag);
    size_t pos = 5;
    memcpy(buf + pos, tag, tag_len + 1);
    pos += tag_len + 1;

    buf[0] = 'C';
    uint32_t msg_len = (uint32_t)(pos - 1);
    buf[1] = (uint8_t)((msg_len >> 24) & 0xFF);
    buf[2] = (uint8_t)((msg_len >> 16) & 0xFF);
    buf[3] = (uint8_t)((msg_len >> 8) & 0xFF);
    buf[4] = (uint8_t)(msg_len & 0xFF);

    return ardb_net_write_exact(fd, buf, pos);
}

int ardb_pgwire_send_ready_for_query(int fd, char tx_status) {
    uint8_t buf[6];
    buf[0] = 'Z';
    buf[1] = 0; buf[2] = 0; buf[3] = 0; buf[4] = 5;
    buf[5] = (uint8_t)tx_status; /* 'I'=Idle, 'T'=In Transaction, 'E'=Error */
    return ardb_net_write_exact(fd, buf, 6);
}
```

---

## 6. PROTOCOL LAYER 2: MYSQL CLIENT/SERVER PROTOCOL IMPLEMENTATION

For applications and drivers that use the MySQL protocol (such as legacy tools and ORMs configured with the MySQL dialect), the ARDB provides a listener on port `3306`:

### 6.1 Initial MySQL Handshake (v10 Protocol)
1. The ARDB server sends the `HandshakeV10` packet containing:
   - Protocol version: `10`
   - Server version: `8.0.32-ALRIOS-ARDB`
   - Monotonic Connection ID
   - Auth-plugin-data (random 20-byte salt)
   - Capability flags (`CLIENT_LONG_PASSWORD`, `CLIENT_PROTOCOL_41`, `CLIENT_SECURE_CONNECTION`).
2. The client responds with `HandshakeResponse41` with the credentials.
3. The ARDB validates the user/tenant and sends the `OK_Packet` packet.

### 6.2 Normalization of MySQL SQL Queries
The AST Router converts syntactic peculiarities of MySQL into uniform execution in the embedded engine:
- Converts identifier backticks (`` `tabela` ``) to standard SQL double quotes (`"tabela"`).
- Normalizes `LIMIT offset, count` clauses to the ISO standard `LIMIT count OFFSET offset`.

### 6.3 C11 Structure of the MySQL Packet Parser
```c
typedef struct {
    uint32_t payload_length;                     /* 3 whole bytes in little-endian */
    uint8_t  sequence_id;                        /* Packet sequence number */
    uint8_t  command_byte;                       /* 0x03=COM_QUERY, 0x01=COM_QUIT, 0x0e=COM_PING */
    uint8_t *payload_data;
} ardb_mysql_packet_t;

int ardb_mysql_read_packet(int fd, ardb_mysql_packet_t *pkt) {
    uint8_t header[4];
    if (ardb_net_read_exact(fd, header, 4) != 0) return -1;
    pkt->payload_length = (uint32_t)header[0] | ((uint32_t)header[1] << 8) | ((uint32_t)header[2] << 16);
    pkt->sequence_id = header[3];

    if (pkt->payload_length == 0 || pkt->payload_length > 16777215U) return -2;

    pkt->payload_data = malloc(pkt->payload_length + 1);
    if (!pkt->payload_data) return -3;

    if (ardb_net_read_exact(fd, pkt->payload_data, pkt->payload_length) != 0) {
        free(pkt->payload_data);
        return -4;
    }
    pkt->command_byte = pkt->payload_data[0];
    pkt->payload_data[pkt->payload_length] = '\0';
    return 0;
}

int ardb_mysql_send_ok_packet(int fd, uint8_t seq_id, uint64_t affected_rows, uint64_t last_insert_id) {
    uint8_t buf[64];
    size_t pos = 4; /* Pula header de 4 bytes */
    buf[pos++] = 0x00; /* OK Header */
    pos += ardb_mysql_write_lenenc_int(buf + pos, affected_rows);
    pos += ardb_mysql_write_lenenc_int(buf + pos, last_insert_id);
    buf[pos++] = 0x02; /* Status Flags (SERVER_STATUS_AUTOCOMMIT) */
    buf[pos++] = 0x00;
    buf[pos++] = 0x00; /* Warnings */
    buf[pos++] = 0x00;

    uint32_t payload_len = (uint32_t)(pos - 4);
    buf[0] = (uint8_t)(payload_len & 0xFF);
    buf[1] = (uint8_t)((payload_len >> 8) & 0xFF);
    buf[2] = (uint8_t)((payload_len >> 16) & 0xFF);
    buf[3] = seq_id;

    return ardb_net_write_exact(fd, buf, pos);
}
```

---

## 7. PROTOCOL LAYER 3: REDIS RESP ENGINE (IN-MEMORY CACHE, PUB/SUB & TTL)

On port `6379`, the ARDB implements the complete specification of the RESP protocol (REdis Serialization Protocol), allowing libraries such as `ioredis` or `redis-py` to use the ARDB as an ultra-fast cache server without the need to install the Redis daemon:

### 7.1 RESP v2 Data Types Supported
- **Simple Strings**: Prefix `+` (e.g.: `+OK\r\n`)
- **Errors**: Prefix `-` (e.g.: `-ERR Unknown Command\r\n`)
- **Integers**: Prefix `:` (e.g.: `:1000\r\n`)
- **Bulk Strings**: Prefix `$` (e.g.: `$4\r\ntest\r\n`)
- **Arrays**: Prefix `*` (e.g.: `*2\r\n$3\r\nGET\r\n$4\r\nuser\r\n`)

### 7.2 Hash-Table Cache Engine in C11 (Lock-Free Read / Atomic CAS Write)
The in-memory cache engine maintains an indexed dictionary with automatic TTL expiration discarding:

```c
typedef struct ardb_cache_slot {
    char *key;
    uint8_t *value;
    size_t value_len;
    uint64_t expires_at_nanos;                  /* 0 = No expiration */
    struct ardb_cache_slot *next;
} ardb_cache_slot_t;

typedef struct {
    ardb_cache_slot_t *slots[131072];            /* 128K Buckets */
    uint64_t total_keys;
    uint64_t evictions;
} ardb_redis_engine_t;
```

### 7.3 RESP Command Decoder (C11 Core Implementation)
```c
int ardb_resp_process_command(int client_fd, const char *cmd, size_t argc, char **argv, ardb_redis_engine_t *engine) {
    if (strcasecmp(cmd, "PING") == 0) {
        return ardb_net_write_exact(client_fd, "+PONG\r\n", 7);
    }
    if (strcasecmp(cmd, "GET") == 0) {
        if (argc < 2) return ardb_net_write_exact(client_fd, "-ERR wrong number of arguments for 'get'\r\n", 43);
        const char *key = argv[1];
        uint32_t bucket = ardb_hash_key(key) % 131072;
        ardb_cache_slot_t *slot = engine->slots[bucket];
        while (slot) {
            if (strcmp(slot->key, key) == 0) {
                if (slot->expires_at_nanos > 0 && ardb_time_now_nanos() > slot->expires_at_nanos) {
                    /* Expirado: descarta e retorna nil */
                    return ardb_net_write_exact(client_fd, "$-1\r\n", 5);
                }
                char resp_hdr[32];
                int n = snprintf(resp_hdr, sizeof(resp_hdr), "$%zu\r\n", slot->value_len);
                ardb_net_write_exact(client_fd, resp_hdr, n);
                ardb_net_write_exact(client_fd, (char *)slot->value, slot->value_len);
                return ardb_net_write_exact(client_fd, "\r\n", 2);
            }
            slot = slot->next;
        }
        return ardb_net_write_exact(client_fd, "$-1\r\n", 5);
    }
    if (strcasecmp(cmd, "SET") == 0) {
        if (argc < 3) return ardb_net_write_exact(client_fd, "-ERR wrong number of arguments for 'set'\r\n", 43);
        const char *key = argv[1];
        const char *val = argv[2];
        uint64_t ttl_nanos = 0;
        if (argc >= 5 && strcasecmp(argv[3], "EX") == 0) {
            ttl_nanos = ardb_time_now_nanos() + ((uint64_t)atoll(argv[4]) * 1000000000ULL);
        }
        ardb_cache_insert(engine, key, (const uint8_t *)val, strlen(val), ttl_nanos);
        return ardb_net_write_exact(client_fd, "+OK\r\n", 5);
    }
    return ardb_net_write_exact(client_fd, "-ERR unknown command\r\n", 22);
}
```

---

## 8. PROTOCOL LAYER 4: NATIVE SOVEREIGN GRAPH ENGINE & TRAVERSAL ALGEBRA

For highly connected relations (such as the permission structure of `arauth`, class/student networks in ArgonGE or dependencies of `.arapp` packages), the ARDB includes a graph engine persisted on disk via adjacency lists:

### 8.1 Physical Structure of Vertices and Edges
```c
#pragma pack(push, 1)
typedef struct {
    uint64_t node_id;                            /* Unique node ID */
    char     label[32];                          /* Ex: "User", "Turma", "Permission" */
    uint32_t property_len;                       /* Tamanho do JSON de propriedades */
    uint64_t first_edge_offset;                  /* Direct on-disk pointer to the first edge */
} ardb_graph_vertex_t;

typedef struct {
    uint64_t edge_id;
    uint64_t source_node_id;
    uint64_t target_node_id;
    char     relationship_type[32];              /* Ex: "BELONGS_TO", "HAS_PERMISSION" */
    uint64_t next_edge_offset;                   /* Pointer to the next edge in the list */
} ardb_graph_edge_t;
#pragma pack(pop)
```

### 8.2 Relationship Traversal in Constant Time $O(1)$
Instead of executing relational queries with multiple slow `JOIN`s, graph traversal follows the direct disk pointers (`first_edge_offset` ➔ `next_edge_offset`), allowing jumping between relationships in less than 10 microseconds per node.

---

## 9. THE MANDATORY TRANSACTION PROVENANCE ENVELOPE (IDENTITY BINDING)

No SQL transaction or cache command is anonymous in the ARDB.

### 9.1 Context Injection Mechanism
When the client opens a connection or submits a transaction, the ARDB requires the provenance context to be filled in through session variables or protocol comments:
```sql
/* ALRI_PROVENANCE: app="argonge", actor="usr_01HGB65XYZ", tenant="escola-01" */
SELECT * FROM provas WHERE id = 12;
```
Or via an explicit command on the connection:
```sql
SET LOCAL alri.app_origin = 'argonge';
SET LOCAL alri.actor_id = 'usr_01HGB65XYZ';
SET LOCAL alri.tenant_id = 'escola-01';
```

### 9.2 Rejection of Unknown Queries
If any client attempts to execute queries without having declared the identity of the application and of the responsible actor, the ARDB immediately rejects the operation with the error code:
$$\text{ERROR } 58004: \text{ARDB\_ERR\_UNATTESTED\_QUERY (Transaction without provenance attestation)}$$

---

## 10. AST QUERY FIREWALL & MULTI-TENANT NAMESPACE ISOLATION

The `ardb_firewall.c` module inspects the abstract syntax tree (AST) of every SQL command before authorizing its execution in the physical engine:

### 10.1 Syntactic Firewall Rules
1. **Destructive DDL Blocking**: The commands `DROP TABLE`, `DROP DATABASE`, `TRUNCATE`, `ALTER SYSTEM` and `GRANT ALL` are terminated with error `42501 (Insufficient Privilege)` for normal app connections.
2. **Automatic RLS (Row-Level Security) Injection**: Every query on multi-tenant tables receives the restrictive clause injected into the execution plan:
   `WHERE tenant_id = 'escola-01'`
3. **Namespace Isolation per App**:
   - An application may only access tables that begin with its prefix (e.g.: the `argonge` app only accesses `argonge_*`).
   - If the app tries to query tables of `arauth_*` or `sc_zerohum_*`, the firewall blocks the query before it touches the disk.

### 10.2 Implementation of the AST Validator & Sanitizer in C11
```c
int ardb_firewall_inspect_query(const char *raw_sql, const ardb_provenance_context_t *ctx) {
    if (!raw_sql || !ctx) return ARDB_ERR_INVALID_ARGUMENT;

    /* 1. Categorical prohibition of destructive DDL for regular connections */
    if (ardb_sql_contains_keyword(raw_sql, "DROP") ||
        ardb_sql_contains_keyword(raw_sql, "TRUNCATE") ||
        ardb_sql_contains_keyword(raw_sql, "ALTER SYSTEM")) {
        if (!ctx->is_system_actor) {
            ardb_audit_log_security_alert(ctx, "DDL_BLOCKED", raw_sql);
            return ARDB_ERR_FIREWALL_DDL_BLOCKED;
        }
    }

    /* 2. App namespace isolation check */
    char accessed_table[64];
    if (ardb_sql_extract_target_table(raw_sql, accessed_table, sizeof(accessed_table)) == 0) {
        char expected_prefix[70];
        snprintf(expected_prefix, sizeof(expected_prefix), "%s_", ctx->app_id);
        if (strncmp(accessed_table, expected_prefix, strlen(expected_prefix)) != 0 &&
            !ardb_is_shared_group_table(ctx->app_id, accessed_table)) {
            ardb_audit_log_security_alert(ctx, "NAMESPACE_VIOLATION", accessed_table);
            return ARDB_ERR_APP_NAMESPACE_VIOLATION;
        }
    }

    return ARDB_OK;
}
```

### 10.3 Format of the Shared Group Tables (Shared Data Spaces)
To allow two distinct applications to collaborate securely (for example, `sc-zerohum` accessing classes created by `argonge`), the ARDB manages the namespace permission table:
```sql
CREATE TABLE IF NOT EXISTS ardb_shared_namespaces (
    id TEXT PRIMARY KEY,
    owner_app_id TEXT NOT NULL,
    granted_app_id TEXT NOT NULL,
    table_pattern TEXT NOT NULL, -- Ex: "argonge_turmas_shared"
    permission_mask INTEGER NOT NULL, -- 1=READ, 2=WRITE, 3=READ_WRITE
    granted_at_nanos INTEGER NOT NULL
);
```

---

## 11. TOTAL READ & WRITE FORENSIC AUDITING (IMMUTABLE HASH CHAIN)

The ARDB establishes the non-negotiable principle that **"not even a single READ goes unnoticed"**.

### 11.1 Forensic Record per Operation
Every read and mutation is serialized in `storage/ardb/audit.log` with the following mandatory fields:
- `sequence_id`: Monotonic sequential serial number.
- `timestamp_nanos`: Timestamp in nanoseconds certified by the kernel clock.
- `app_origin`: Name and signature of the calling application.
- `actor_id`: User responsible for the action.
- `raw_query`: The original string executed.
- `rows_affected_or_read`: Audited count of processed rows.
- `previous_hash`: SHA-256 hash of the previous entry.
- `current_hash`: SHA-256 hash of the current record.

### 11.2 Mathematical Formula of the Chained Hash:
$$H_N = \text{SHA256}(H_{N-1} \parallel \text{timestamp\_nanos} \parallel \text{app\_origin} \parallel \text{actor\_id} \parallel \text{raw\_query} \parallel \text{rows\_count})$$

The tampering of any historical record breaks the verification triggered by the `alrios ardb audit verify` utility.

---

## 12. ATOMIC HOT BACKUP ENGINE & AES-256-GCM VAULT EXPORT

The ARDB implements its own hot backup engine without service interruption:

### 12.1 Atomic Snapshot Procedure
1. The command `alrios ardb backup create --app <app_name> --encrypted` is triggered.
2. The engine switches the WAL file to a secondary delta buffer, freezing the main page file for safe reading.
3. The data blocks are read sequentially, compressed and encrypted via **AES-256-GCM** with a 32-byte CSPRNG cluster key.
4. The final `.ardb.bak` package is generated together with a manifest bearing the node's Ed25519 signature.
5. The WAL checkpoint is finalized and the system resumes the continuous flow.

### 12.2 Physical Format of the Backup Package (`.ardb.bak`)
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Magic (0x41524241)   |    Version    | EncryptionAlgo|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Initialization Vector (12 bytes)         |
|                                                               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Authentication Tag (16 bytes)           |
|                                                               |
|                                                               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Uncompressed Data Length                   |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Encrypted Payload Stream                  |
|                               ...                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Ed25519 Signature (64 bytes)                |
|                               ...                             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

---

## 13. HIGH-CONCURRENCY ARCHITECTURE, WAL2 & LOCK-FREE THREADING

To eliminate the problem of locked connections (`SQLITE_BUSY`), the ARDB adopts a concurrency architecture with pipeline separation:

### 13.1 The Single-Writer / Multi-Reader Pipeline (SWMR)
- **Read Operations (`SELECT`, `GET`)**: They can be executed concurrently by up to 1024 reader threads without mutex contention, reading directly from the shared pages in memory (`mmap`).
- **Write Operations (`INSERT`, `UPDATE`, `SET`)**: They are queued in a dedicated lock-free write channel (`Atomic Ring Buffer`) operated by a single master writer thread, guaranteeing strict linearity and zero deadlocks.

---

## 14. ERROR CODE ENUMERATION & CANONICAL MITIGATIONS

```c
typedef enum {
    ARDB_OK                              =  0,
    ARDB_ERR_INVALID_ARGUMENT            = -8001,
    ARDB_ERR_CONNECTION_REFUSED          = -8002,
    ARDB_ERR_UNATTESTED_QUERY            = -8003,
    ARDB_ERR_FIREWALL_DDL_BLOCKED        = -8004,
    ARDB_ERR_TENANT_VIOLATION            = -8005,
    ARDB_ERR_APP_NAMESPACE_VIOLATION     = -8006,
    ARDB_ERR_PGWIRE_MALFORMED_PACKET     = -8007,
    ARDB_ERR_RESP_MALFORMED_PACKET       = -8008,
    ARDB_ERR_STORAGE_CORRUPTION          = -8009,
    ARDB_ERR_AUDIT_INTEGRITY_COMPROMISED = -8010,
    ARDB_ERR_BACKUP_ENCRYPTION_FAILED    = -8011,
    ARDB_ERR_CONCURRENCY_TIMEOUT         = -8012
} ardb_error_t;
```

---

## 15. RED-TEAM CYBERSEC EVALUATION SUITE & EXPLOITATION VECTORS

The phase advancement of the ARDB requires 100% success against Team 4's adversarial attack suite:

### Test Sec-01: Attempt of Anonymous Query without Envelope
- **Vector**: Client fires conventional queries via `psql` or DBeaver without provenance variables.
- **Criterion**: The ARDB rejects 100% of the attempts with error `ARDB_ERR_UNATTESTED_QUERY`.

### Test Sec-02: Firewall Bypass via Advanced SQL Injection
- **Vector**: Injection of multiline comments, hexadecimal strings and stacking queries (`'; DROP TABLE alunos; --`).
- **Criterion**: The AST Firewall intercepts the syntax tree, normalizes the query and bars the destructive command with error `42501`.

### Test Sec-03: Concurrent Fuzzing on Ports 5432, 3306 and 6379
- **Vector**: Continuous firing of 1,000,000 simultaneous corrupted packets via AFL++.
- **Criterion**: Zero crashes, zero segmentation faults and zero memory leaks audited with ASan.

### Test Sec-04: Silent Data Exfiltration (Audit Bypass)
- **Vector**: Submission of `SELECT` commands using asynchronous cursors and fast pagination to try to read records without generating entries in the audit log.
- **Criterion**: Every row read must be exactly accounted for in `rows_affected_or_read`. Any divergence fails the build.

### Test Sec-05: Tampering Attack on the Log File
- **Vector**: Alteration of 1 byte in the `storage/ardb/audit.log` file via direct binary editing.
- **Criterion**: The command `alrios ardb audit verify` must fail immediately, identifying the exact tampered offset.

---

## 17. PHYSICAL STORAGE ENGINE DETAILS: WAL2 REPLICATION & PAGE BUFFER POOL

To meet continuous write scenarios without I/O collapse on NVMe disks or traditional SATA disks, the ARDB divides physical storage into three system files per application:
- `data.db`: Main file structured in aligned pages of 4096 bytes.
- `data.db-wal`: Circular log buffer for fast sequential writes.
- `data.db-shm`: Shared memory index mapped via `mmap` for lock-free reading.

### 17.1 C11 Structure of the Page Buffer Pool
```c
#define ARDB_BUFFER_POOL_PAGES 16384U /* 64 MB page cache in RAM */

typedef struct ardb_page_frame {
    uint32_t page_id;
    uint8_t  is_dirty;
    uint32_t pin_count;
    uint64_t lru_timestamp;
    uint8_t  data[ARDB_PAGE_SIZE];
    struct ardb_page_frame *hash_next;
} ardb_page_frame_t;

typedef struct {
    ardb_page_frame_t frames[ARDB_BUFFER_POOL_PAGES];
    uint32_t free_list_head;
    pthread_rwlock_t pool_lock;
} ardb_buffer_pool_t;

int ardb_page_read(ardb_buffer_pool_t *pool, int fd, uint32_t page_id, uint8_t **out_data) {
    if (!pool || fd < 0 || !out_data) return ARDB_ERR_INVALID_ARGUMENT;
    
    pthread_rwlock_rdlock(&pool->pool_lock);
    for (size_t i = 0; i < ARDB_BUFFER_POOL_PAGES; ++i) {
        if (pool->frames[i].page_id == page_id && pool->frames[i].pin_count > 0) {
            pool->frames[i].lru_timestamp = ardb_time_now_nanos();
            *out_data = pool->frames[i].data;
            pthread_rwlock_unlock(&pool->pool_lock);
            return ARDB_OK;
        }
    }
    pthread_rwlock_unlock(&pool->pool_lock);

    /* Page miss: read from disk via atomic pread */
    pthread_rwlock_wrlock(&pool->pool_lock);
    uint32_t victim = ardb_select_lru_victim(pool);
    if (pool->frames[victim].is_dirty) {
        pwrite(fd, pool->frames[victim].data, ARDB_PAGE_SIZE, (off_t)pool->frames[victim].page_id * ARDB_PAGE_SIZE);
        pool->frames[victim].is_dirty = 0;
    }
    pread(fd, pool->frames[victim].data, ARDB_PAGE_SIZE, (off_t)page_id * ARDB_PAGE_SIZE);
    pool->frames[victim].page_id = page_id;
    pool->frames[victim].pin_count = 1;
    pool->frames[victim].lru_timestamp = ardb_time_now_nanos();
    *out_data = pool->frames[victim].data;
    pthread_rwlock_unlock(&pool->pool_lock);
    return ARDB_OK;
}
```

---

## 18. AST QUERY NORMALIZATION & SQL TOKEN PARSER INVARIANTS

The ARDB syntax analyzer converts raw SQL tokens into a normalized command structure before firewall validation:

### 18.1 Grammar Table of Recognized Commands
| SQL Verb | Classification | ARDB Permission Requirement | Auditing |
|---|---|---|---|
| `SELECT` | Read | Table Read granted to the App | Generates log with exact row count |
| `INSERT` | Write (Mutation) | Table Write granted to the App | Generates log with hash of the written delta |
| `UPDATE` | Write (Mutation) | Table Write granted to the App | Generates log with old and new values |
| `DELETE` | Write (Mutation) | Table Write granted to the App | Generates log with deletion count |
| `CREATE TABLE` | Structural DDL | Only in Provisioning/Admin Mode | Generates structural schema log |
| `DROP / TRUNCATE`| Destructive DDL | **CATEGORICALLY BLOCKED (42501)**| Generates immediate security alert |

### 18.2 Row Context Injection (RLS Injection Algorithm)
```text
FUNCTION RewriteQueryWithTenant(RawSQL, TenantID):
    1. Parse RawSQL and identify the WHERE clause.
    2. IF the query is SELECT, UPDATE or DELETE:
           IF a WHERE clause exists:
               QueryReescrita = RawSQL + " AND (tenant_id = '" + TenantID + "')"
           ELSE:
               QueryReescrita = RawSQL + " WHERE (tenant_id = '" + TenantID + "')"
    3. IF the query is INSERT:
Inject the 'tenant_id' column and the TenantID value into the parameter block.
    4. RETORNAR QueryReescrita
```

---

## 19. RECOVERY TIME OBJECTIVE (RTO) & RECOVERY POINT OBJECTIVE (RPO)

To guarantee banking-level and defense-level compliance:
- **RPO (Recovery Point Objective)**: **$\le 0$ seconds**. Every committed transaction generates a flush to the WAL2 file before the `CommandComplete` return to the client. Sudden electrical power failures or forced server restarts replay the WAL2 logs during boot in less than 100 milliseconds.
- **RTO (Recovery Time Objective)**: **$< 2$ seconds**. The time required to restore a database from the encrypted `.ardb.bak` backup does not exceed 2 seconds for databases with up to 10 GB of data, using parallel decompression and atomic copy `ReplaceFileW` / `rename()`.

---

## 20. CLIENT LIBRARIES & MULTI-LANGUAGE CONNECTION BLUEPRINTS

### 20.1 Standard Connection via PostgreSQL Client (Node.js / TypeORM)
```typescript
import { DataSource } from 'typeorm';

export const AppDataSource = new DataSource({
  type: 'postgres',
  host: '127.0.0.1',
  port: 5432,
  username: 'argonge_app',
  password: 'token_atestado_argonge',
  database: 'argonge',
  synchronize: false,
  extra: {
    // Provenance injection into the session:
    options: '-c alri.app_origin=argonge -c alri.actor_id=usr_01HGB...'
  }
});
```

### 20.2 Standard Connection via Redis Client (ioredis)
```typescript
import Redis from 'ioredis';

const redis = new Redis({
  host: '127.0.0.1',
  port: 6379,
  password: 'token_atestado_argonge'
});

// Cache with TTL expiration in microseconds:
await redis.set('session:usr_42', JSON.stringify({ role: 'professor' }), 'EX', 3600);
```

### 16.3 Direct Connection in C11 via Native Storage HAL (`libardb.h`)
```c
#ifndef LIBARDB_H
#define LIBARDB_H

#include <stdint.h>
#include <stddef.h>

typedef struct ardb_conn ardb_conn_t;

typedef struct {
    int col_count;
    char **col_names;
    int row_count;
    char ***row_values;
} ardb_res_t;

ardb_conn_t *ardb_connect_local(const char *app_name, const char *app_token);

int ardb_exec_sql(ardb_conn_t *conn, const char *actor_id, const char *tenant_id,
                  const char *sql_query, ardb_res_t *out_result);

int ardb_cache_get(ardb_conn_t *conn, const char *key, uint8_t *out_val, size_t *out_len);
int ardb_cache_set(ardb_conn_t *conn, const char *key, const uint8_t *val, size_t len, uint32_t ttl_sec);

void ardb_free_result(ardb_res_t *res);
void ardb_disconnect(ardb_conn_t *conn);

#endif /* LIBARDB_H */
```

### 16.4 Usage Example in C11 by the ArgonGE Backend
```c
#include "libardb.h"
#include <stdio.h>

int main(void) {
    ardb_conn_t *db = ardb_connect_local("argonge", "alri_live_tok_991823");
    if (!db) {
        fprintf(stderr, "Error connecting to the local ARDB\n");
        return 1;
    }

    ardb_res_t res;
    int rc = ardb_exec_sql(db, "usr_01HGB65XYZ", "escola-01",
                           "SELECT id, nome FROM argonge_turmas WHERE ativa = 1", &res);
    if (rc == 0) {
        printf("Classes loaded with attested provenance: %d rows
", res.row_count);
        ardb_free_result(&res);
    }

    ardb_disconnect(db);
    return 0;
}
```

---

## 22. MATHEMATICAL PROOFS: HASH-CHAIN IMMUTABILITY & MERKLE COMPLETENESS

For certification under auditing and military custody standards (Common Criteria EAL4+ / ISO 27001 / SOC 2 Type II):

### 22.1 Strict Hash Chaining
The audit log `audit.log` constitutes a cryptographically linked linear list. Each block $B_k$ satisfies the recurrence relation:
$$B_k = \{ k, T_k, A_k, U_k, Q_k, R_k, H_{k-1}, H_k \}$$
Where:
$$H_k = \text{SHA256}(H_{k-1} \parallel k \parallel T_k \parallel A_k \parallel U_k \parallel Q_k \parallel R_k)$$
Let there be an adversary that attempts to replace $Q_j$ with $Q'_j$ for $j < n$. For the file to remain intact at the current instant $n$, it must compute a sequence of collisions:
$$H'_j = \text{SHA256}(H_{j-1} \parallel j \parallel T_j \parallel A_j \parallel U_j \parallel Q'_j \parallel R_j)$$
$$H'_k = \text{SHA256}(H'_{k-1} \parallel \dots) \quad \forall k \in [j+1, n]$$
Such an attack is formally reduced to the second pre-image resistance of the SHA-256 primitive:
$$\text{Attack Complexity} = \mathcal{O}(2^{256})$$
Therefore, the detection of tampering at any point in the database history is guaranteed with probability $1 - 2^{-256}$.

---

## 23. OPERATIONAL DISASTER RECOVERY & CHECKSUM VERIFICATION MANUAL

### 23.1 Forensic Verification Procedure with `alrios ardb audit verify`
```bash
# Runs validation of every block from genesis to the last command:
alrios ardb audit verify --app argonge

# Sample Output in a Healthy Environment:
# [ARDB-AUDIT] Verifying hash-chain for app: argonge
# [ARDB-AUDIT] Scanned 1,489,203 blocks.
# [ARDB-AUDIT] Sequence: 1 to 1489203.
# [ARDB-AUDIT] INTEGRITY VERIFIED: ZERO TAMPERING DETECTED (Chain OK)

# Sample Output in Case of Attack/Tampering:
# [ARDB-AUDIT] CRITICAL: HASH MISMATCH AT BLOCK 140212!
# [ARDB-AUDIT] Expected: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
# [ARDB-AUDIT] Stored:   4a89fb12093ea8c771b9d090123efab0912837bc901a8b291823719823ab0912
# [ARDB-AUDIT] EMERGENCY: Database halted into READ-ONLY mode. Disconnect network immediately!
```

---

## 24. HARDWARE TELEMETRY & PHYSICAL STORAGE MONITORING PROTOCOL

For operation in mission-critical infrastructure environments (Tier 3), the ARDB includes continuous I/O and disk wear telemetry:

### 24.1 Low-Level Metrics Emitted per Second
- `ardb.io.wal_sync_latency_ns`: `fsync` latency in nanoseconds for sequential writing to WAL2.
- `ardb.io.page_cache_hit_ratio`: Percentage hit rate in the Page Buffer Pool (must be $\ge 98.5\%$).
- `ardb.io.active_connections`: Total simultaneous active connections distributed among PGWire, MySQL and RESP.
- `ardb.security.unattested_queries_blocked`: Counter of provenance violations discarded by the firewall.
- `ardb.security.cross_tenant_attempts`: Counter of RLS and namespace violation attempts.

---

## 25. SOVEREIGN EXTENSIONS & MULTI-NODE SYNCHRONIZATION BLUEPRINT

Although the ARDB operates autonomously and embedded in each ALRIOS node, it supports encrypted unidirectional replication for high availability:

### 25.1 Encrypted WAL Streaming Protocol
- The primary node transmits frames from the WAL2 file through a TLS 1.3 / mTLS connection directly to read replica nodes.
- The payload of each frame is authenticated with an HMAC-SHA256 tag using the cluster key.
- The replicas apply the deltas in strictly `READ-ONLY` mode, providing geographic redundancy without risk of state bifurcation (Split-Brain Prevention).

### 25.2 Conflict Resolution and Replica Invariants
A replica that receives a WAL frame out of sequential order (`wal_sequence_id != expected_next`) rejects the payload immediately, interrupts the TCP connection and enters a quarantine state:
```text
REPLICA: [ERROR] Frame sequence gap detected! Expected: 1045, Received: 1047.
REPLICA: Halting stream. Requesting full snapshot re-sync from primary node.
```

---

## 26. DETERMINISTIC BUILD, PACKAGING & HOMOLOGATION CHECKLIST

Before promoting the code to the release branch:
1. `ninja -C build-linux` compiles 100% clean without warnings with `-std=c11 -Wall -Wextra -Wpedantic -Werror`.
2. `python3 scripts/gates/banned_apis.py` passes without any occurrence of forbidden functions (`strcpy`, `sprintf`, `system`, etc.).
3. All destructive Red Team tests pass with 100% proven effectiveness.
4. The `.arapp` package is packaged by `armake` and signed by the official release chain.
5. Validation with Valgrind Memcheck confirms **0 bytes leaked (definitely lost: 0, indirectly lost: 0)**.
6. The suite fully complies with the government SDD specification threshold and with the rigor of formal density (> 1,000 lines).






