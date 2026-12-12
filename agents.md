Every member should provide these two original PDFs:
- CSE461 Project Specification.pdf
- team-plan.pdf

In addition, they should provide the following files from your GitHub repository:
GitHub file	Why they need it

README.md	Overall project understanding
docs/project_plan.md	Project scope, technologies and timeline
docs/interfaces.md	Agreed function names, parameters and return types
docs/architecture.md	How all modules work together
docs/system_architecture.png	Visual system architecture
docs/network_protocol.md	Network communication and security requirements
docs/research_objectives.md	Project objectives
requirements.txt	Required Python libraries
.gitignore	Files that must not be uploaded
----------------------------------------------
What each member specifically needs

Member 2 

— AES Block Cipher
Additional files to upload
modules/aes_module.py
tests/test_aes.py
network/secure_channel.py
network/security_utils.py

Files they are responsible for developing
- modules/aes_module.py
- tests/test_aes.py
Dependencies: None to start their implementation.

--------------------------------------

Member 3
— RSA Public-Key Cryptosystem
Additional files to upload
modules/rsa_module.py
tests/test_rsa.py
network/handshake.py
network/security_utils.py
modules/aes_module.py (when available from member 2)

Files they are responsible for developing
- modules/rsa_module.py
- tests/test_rsa.py
Dependencies: None for core RSA functionality. Member 2 for the final hybrid encryption helper.
------------------------------------------

Member 4

— Hashing, HMAC and Testing
Additional files to upload
modules/hashing_module.py
tests/test_hashing.py
network/security_utils.py
network/replay_protection.py
network/secure_channel.py
network/protocol.py
tests/test_network.py
tests/test_replay_protection.py
tests/test_security_utils.py
tests/test_integration.py

Files they are responsible for developing
- modules/hashing_module.py
- tests/test_hashing.py
- Overall testing and integration test plan
Dependencies: None for hashing and HMAC. Other members for final integration testing.

------------------------------------------

Member 5 

— Key Management and Report
Additional files to upload
modules/key_management.py
tests/test_key_management.py
network/handshake.py
network/secure_channel.py
modules/aes_module.py (when available from member 2)
modules/rsa_module.py (when available from member 3)

Files they are responsible for developing
- modules/key_management.py
- tests/test_key_management.py
- Final report in Word and PDF
Dependencies: Members 2 and 3 for complete key management integration.
-----------------------------------

Member 6 — Authentication and User Interface
Additional files to upload
modules/authentication.py
tests/test_authentication.py
network/client.py
network/server.py
network/protocol.py
network/handshake.py
network/secure_channel.py
ui/cli.py
main.py
docs/requirements.md
modules/rsa_module.py (when available from member 3)

Files they are responsible for developing
- modules/authentication.py
- tests/test_authentication.py
- ui/cli.py
- main.py — coordinated with you
- docs/requirements.md
Dependencies: Member 3 for RSA authentication and you for final networking integration.
