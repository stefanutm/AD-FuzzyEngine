# AD-Fuzzy-SOAR — Sistem Inteligent de Inferență Fuzzy Mamdani pentru Evaluarea Riscului, Securitatea Datelor și Răspuns la Incidente în Active Directory

Acest proiect implementează o arhitectură **Multi-Strat de Inferență Fuzzy de tip Mamdani** în Python (`scikit-fuzzy`, `numpy`, `scipy`, `networkx`, `pandas`, `requests`, `matplotlib`), proiectată pentru evaluarea riscului cibernetic și a securității datelor în infrastructuri **Active Directory (Windows Domain Controllers / Member Servers / Workstations și noduri Linux integrate prin SSSD/Kerberos)**.

Sistemul este integrat bidirecțional cu **SIEM-ul Wazuh** (care primește raportul de inferență fuzzy și ia decizia de Active Response), **Ansible Playbooks**, scripturi native **PowerShell (`.ps1`)** și **Bash (`.sh`)**, precum și alerte în timp real pe **Discord Webhook**.

---

## Arhitectura Motorului de Inferență Fuzzy Mamdani (3 Straturi)

### 1. Sub-sistemul 1: Risc de Identitate și Autentificare AD (`identity_risk`)
- **Intrări (Antecedente):**
  - `failed_logons` $[0, 100]$: Frecvența și severitatea autentificărilor eșuate (`EventID 4625`, `4771`, `4776`, `4740`, `pam_sss`) — mulțimi fuzzy: `normal`, `moderat`, `ridicat`, `bruteforce_critic`.
  - `kerberos_anomaly` $[0, 100]$: Anomalii de protocol Kerberos/NTLM (`EventID 4768`, `4769` cu criptare slabă RC4 `0x17` specific **Kerberoasting**, `4624` LogonType 3 NTLM specific **Pass-the-Hash**, **Golden Ticket**) — mulțimi fuzzy: `benign`, `suspect`, `kerberoasting_pth`, `golden_ticket`.
  - `privilege_level` $[0, 10]$: Nivelul de privilegiu al contului vizat (`standard_user`, `service_account`, `local_admin`, `tier0_domain_admin`).
- **Ieșire (Consecvent):** `identity_risk` $[0, 100]$ (`scazut`, `mediu`, `ridicat`, `critic`).

### 2. Sub-sistemul 2: Risc de Securitate a Datelor și Mișcare Laterală (`data_security_risk`)
- **Intrări (Antecedente):**
  - `sensitive_data_access` $[0, 100]$: Volumul și criticitatea accesului la partajări SMB (`SYSVOL`, `NETLOGON`, share-uri financiare `EventID 5140/5145`, `4663`) și replicări neautorizate de director (`EventID 4662` cu GUID `DS-Replication-Get-Changes-All` specific **DCSync**) — mulțimi fuzzy: `normal`, `neobisnuit`, `acces_masiv_smb`, `exfiltrare_dcsync`.
  - `lateral_process_anomaly` $[0, 100]$: Execuție la distanță și procese malițioase (`EventID 4688` / Sysmon `1`, `7045` instalare serviciu PsExec, `4104` PowerShell obfuscat, sau pe Linux extragere tichete `/tmp/krb5cc_*` și keytab SSSD) — mulțimi fuzzy: `benign`, `suspect`, `exploatare_activa`, `compromitere_totala`.
  - `context_anomaly` $[0, 10]$: Anomalie contextuală și temporală (autentificare nocturnă, IP extern/nou, modificare GPO `EventID 5136`) — mulțimi fuzzy: `uzual`, `atipic`, `extrem`.
- **Ieșire (Consecvent):** `data_security_risk` $[0, 100]$ (`sigur`, `vulnerabil`, `pericol_ridicat`, `breach_iminent`).

### 3. Sub-sistemul 3 (Master): Scor Global de Risc Cibernetic & Decizie SOAR
- **Intrări:** `identity_risk` $[0, 100]$ $\times$ `data_security_risk` $[0, 100]$ $\times$ `asset_criticality` $[0, 10]$ (`workstation`, `member_server`, `domain_controller`).
- **Ieșiri Defuzzificate (Centroid + comparație cu Bisector, MOM, SOM, LOM):**
  - `global_cyber_risk` $[0, 100]$ $\rightarrow$ Nivel de risc: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
  - `response_urgency` $[0, 100]$ $\rightarrow$ Nivel de răspuns:
    - `MONITOR_LOG` (Wazuh Rule Level 3)
    - `ALERT_AND_AUDIT` (Wazuh Rule Level 8)
    - `CONTAIN_ACCOUNT_AND_HOST` (Wazuh Rule Level 12)
    - `EMERGENCY_DOMAIN_LOCKDOWN` (Wazuh Rule Level 15)

---

## Structura Proiectului

```text
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/
├── .venv/                                  # Mediu virtual Python izolat
├── requirements.txt                        # Dependințe (scikit-fuzzy, numpy, scipy, networkx, pandas, requests, matplotlib, pyyaml)
├── config.yaml                             # Configurație Wazuh API, Discord Webhook și SOAR
├── main.py                                 # Interfață CLI & Daemon
├── ad_fuzzy_soar/
│   ├── __init__.py
│   ├── config.py                           # Dataclasses de configurare
│   ├── fuzzy_engine.py                     # Motorul Mamdani Multi-Strat (scikit-fuzzy) + XAI
│   ├── ad_simulator.py                     # Simulator de atacuri Active Directory & Linux (pandas)
│   ├── wazuh_connector.py                  # Conector HTTP API bidirecțional cu Wazuh SIEM (requests)
│   ├── discord_notifier.py                 # Notificări Rich Embed pe Discord Webhook (requests)
│   ├── incident_response.py                # Orchestrator SOAR (Wazuh + Discord + Ansible + PS1 + SH)
│   └── visualizer.py                       # Generator grafice funcții de apartenență & suprafață 3D
├── ansible/
│   ├── ansible.cfg
│   ├── inventory.yml                       # Inventar Windows AD (WinRM) + Linux Domain Nodes (SSH)
│   └── playbooks/
│       └── ad_incident_response.yml        # Playbook automatizat de izolare și remediere
├── scripts/
│   ├── windows/
│   │   └── ad_response.ps1                 # Script PowerShell pentru Windows AD & Wazuh Active Response
│   └── linux/
│       └── linux_ad_response.sh            # Script Bash pentru noduri Linux din domeniu & Wazuh Active Response
├── wazuh/
│   ├── local_rules_fuzzy_ad.xml            # Reguli Wazuh (110500-110503) care iau decizia Active Response
│   └── ossec_active_response_snippet.conf  # Configurație Active Response pentru ossec.conf
├── data/                                   # Seturi de date sintetice documentate (JSON Schema, CSV, JSON)
│   ├── dataset_schema.json                 # Schema oficială JSON Schema
│   ├── synthetic_calibration_200.csv / .json
│   ├── synthetic_validation_100.csv / .json
│   ├── synthetic_test_200.csv / .json
│   └── synthetic_all_500.csv / .json
├── docs/
│   └── METODOLOGIE_EXPERIMENTALA_ZTS.md    # Documentația academică completă pentru ZTS / Licență
└── reports/
    ├── experiment/                         # Rezultatele și diagramele experimentale (ZTS)
    │   ├── experiment_metrics_summary.json # Metrici cantitative (Precision, Recall, FPR, F1, Latență)
    │   ├── results_register.csv            # Registrul de rezultate (Tabelul din Secțiunea 10)
    │   ├── test_evaluations_comparison.csv # Comparație detaliată pe fiecare înregistrare
    │   ├── policy_audit.jsonl              # Jurnalul de audit al măsurilor de siguranță
    │   ├── fuzzy_fasl_membership_functions.png
    │   ├── fuzzy_fasl_3d_surfaces.png
    │   ├── experiment_confusion_matrices.png
    │   ├── experiment_metric_comparison.png
    │   └── risk_score_distribution.png
    ├── ad_fuzzy_evaluation_report.csv      # Tabelul scenariilor de atac AD exportat cu pandas
    ├── wazuh_fuzzy_events.jsonl            # Evenimentele JSONL trimise către Wazuh SIEM
    └── discord_alerts_payloads.jsonl       # Alertele Rich Embed generate pentru Discord
```

---

## Mod de Utilizare

### Rularea Planului Experimental (ZTS / Licență)

```bash
# Rulare completă pipeline experimental (generare date + evaluare comparativă + grafice + registru)
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/run_experiments.py

# Sau prin main.py:
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/main.py --mode experiment

# Doar generarea setului sintetic documentat (500 înregistrări: calibrare, validare, test)
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/main.py --mode generate-data
```

### Rularea Modurilor Operaționale Active Directory & Wazuh SOAR

```bash
# 1. Rulare scenarii de referință Active Directory (Windows + Linux) și generare grafice + rapoarte
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/main.py --mode simulate-reference

# 2. Generare și evaluare flux sintetic stocastic (ex. 25 de evenimente AD)
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/main.py --mode simulate-stream --count 25

# 3. Evaluare punctuală a unui incident customizat cu trimitere pe Discord Webhook
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/main.py \
  --mode single \
  --os-type windows \
  --host DC01.CORP.CYBERLAB.LOCAL \
  --user svc_sql_prod \
  --src-ip 192.168.64.215 \
  --failed-logons 45 \
  --kerberos-anomaly 88 \
  --privilege-level 8.5 \
  --sensitive-data-access 92 \
  --lateral-process-anomaly 85 \
  --context-anomaly 9.0 \
  --asset-criticality 10.0

# 4. Interogare în timp real a SIEM-ului Wazuh (sau rulare ca Daemon)
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/main.py --mode wazuh-poll
/Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/.venv/bin/python /Users/s3nnnzzzatyeeee/Desktop/dev/fuzzy/main.py --mode daemon --interval 30
```
