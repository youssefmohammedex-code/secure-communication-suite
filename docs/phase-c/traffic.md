# C7 · Local traffic verification

## Observed automated evidence

From the repository in PowerShell run

```powershell
.\.venv\Scripts\python.exe -m pytest -v tests/test_secure_client.py::test_wire_frames tests/test_phase_b.py::test_protected_packet_rejection tests/test_secure_channel.py::test_aes_tag_checked_even_with_valid_hmac
```

These cases passed in the full Windows run. test_wire_frames observed the exact buffers passed to sendall
for its disposable loopback connection. This is framed application data at the socket boundary, not an
independent capture of the network adapter. The test generated fresh secrets and inspected them only in memory.

| Check | Observed result |
|---|---|
| Length prefix | All four-byte big-endian sizes matched the following JSON length |
| Visible exchange | server_hello carried the test public key and challenge. client_key_exchange carried a 256-byte wrapped value, then server_finished and client_finished |
| Key transport | Decryption with the temporary private key matched the challenge followed by the four directional keys. No secret was printed |
| Protected traffic | 11 secure_message frames across welcome, registration, login, echo, logout and disconnect. Distinct nonces and exact field sets |
| Plaintext search | No generated username, password, chat marker, private key or directional key found as literal or Base64 bytes in observed frames and captured output |
| Rejection | Altered ciphertext, tag, HMAC, counter, session ID and duplicate frames terminated the test connection. A separate valid-HMAC test exercises GCM tag rejection |

No raw capture was saved. Passing marker searches is evidence about this exchange only. Payload length,
timing, endpoints, the public key, handshake metadata, transport IDs and counters remain observable.

## Manual Wireshark procedure · optional, not run

The team did not run this optional capture. No packet-capture result is claimed in the report.

Npcap 1.55 appeared in the installed-program registry. Wireshark and TShark were not found on PATH,
in the standard Wireshark location or as registered Wireshark installations. No drivers or packet
capture tools were installed. Use an authorized setup with loopback capture available. If the interface
is missing, leave this test pending. Do not capture on a physical adapter.

1. Use [acceptance](acceptance.md) PIN option **2** and SERVER. Verify the fingerprint independently.
   Close other project clients. In PowerShell use `Get-NetTCPConnection -LocalPort 5000` to check the
   listener belongs to the project and there are no unrelated connections. End this test if the port is shared.
2. In Wireshark select **Adapter for loopback traffic capture** (Npcap loopback,
   often shown as `\\Device\\NPF_Loopback`). Set this **capture filter before starting**:
   `tcp port 5000 and src host 127.0.0.1 and dst host 127.0.0.1`. Start capture.
3. Launch the CLI using the exact CLI command in acceptance.md. Enter the trusted pin.
   Display filter: `ip.addr == 127.0.0.1 && tcp.port == 5000`. Confirm both endpoints
   and port. Capture **C-W1-loopback.png**.
4. Choose 1, enter `wire-demo` and a new throwaway password twice. Choose 2 with the same account.
   Send `CSE461-WIRE-CHECK-7429`, then `/quit`, then 6. Stop capture immediately. Do not save the capture.
5. Select a data packet, right-click and choose **Follow → TCP Stream**. Use ASCII with both directions.
   A four-byte binary prefix precedes each JSON object. Find server_hello, public_key, challenge and
   client_key_exchange with encrypted_keys. Screenshot **C-W2-handshake.png** showing the field names.
6. Inspect secure_message objects for type, session_id, counter, nonce, ciphertext, tag and hmac.
   Search the reassembled stream for the chat marker and `wire-demo`. Neither should appear.
   Do not enter passwords into filters or screenshots. The automated test checks the password explicitly.
   Capture **C-W3-protected.png** with the protected fields, blanking identifiers and unrelated details.
7. For a closer view, substitute the stream number into `tcp.stream == 0 && tcp.len > 0`.
   A display filter such as `tcp contains "CSE461-WIRE-CHECK-7429"` should match nothing,
   but a marker may span segments. Always check the reassembled stream too. Discard the capture.
   Report a failure if any test plaintext appears. Use the automated cases above for tampering and replay.

Interface and filter references: [loopback capture](https://wiki.wireshark.org/CaptureSetup/Loopback),
[following a stream](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html),
[TCP fields](https://www.wireshark.org/docs/dfref/t/tcp.html).
