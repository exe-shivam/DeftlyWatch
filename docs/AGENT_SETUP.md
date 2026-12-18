# Agent Setup & Enrollment — DeftlyWatch

1. Build or download `lookout-agent` (`deftlywatch-agent`).
2. Enroll once using the shared enrollment token (`LOOKOUT_TOKEN`):
   ```bash
   ./deftlywatch-agent enroll --server https://watch.example.com --token "$LOOKOUT_TOKEN"
   ```
3. Run the outbound-only agent on a timer (sends `X-DeftlyWatch-Timestamp` & `X-DeftlyWatch-Nonce` replay-protection headers automatically):
   ```bash
   ./deftlywatch-agent run --server https://watch.example.com --token "$AGENT_TOKEN" --interval 30s
   ```
4. Once all agents are enrolled, set `LOOKOUT_REQUIRE_AGENT_TOKEN=true` and `DEFTLYWATCH_REPLAY_GUARD=true` on the control plane.
