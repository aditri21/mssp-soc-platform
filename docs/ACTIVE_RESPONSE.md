# Active Response — executing containment on customer endpoints

This is the only part of the platform that changes state on customer
infrastructure. Read this fully before switching a tenant to `live`.

---

## What actually happens

```
alert → playbook → containment action → APPROVAL QUEUE → analyst approves
                                                              ↓
                                                    guards (IP / host / user / rate)
                                                              ↓
                                                    resolve Wazuh agent id
                                                              ↓
                          mode=off      → runbook only, nothing sent
                          mode=dry_run  → payload built + shown, nothing sent
                          mode=live     → PUT /active-response?agents_list=<id>
```

Rejecting an approval never executes anything. There is no code path from an
alert straight to execution — approval is mandatory.

---

## 1. Prerequisites on the Wazuh manager

Active response commands must be declared in `/var/ossec/etc/ossec.conf` on the
**manager**. The platform cannot create them for you; it can only invoke them.

```xml
<command>
  <name>firewall-drop</name>
  <executable>firewall-drop</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>

<command>
  <name>disable-account</name>
  <executable>disable-account</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>

<active-response>
  <disabled>no</disabled>
  <command>firewall-drop</command>
  <location>local</location>
  <timeout>1800</timeout>
</active-response>
```

Restart the manager: `systemctl restart wazuh-manager`

`<timeout_allowed>yes</timeout_allowed>` is what lets Wazuh reverse the action
automatically after `<timeout>` seconds. Without it the block is permanent until
someone removes it by hand.

## 2. Command naming

The value you type in the UI is sent verbatim as the API's `command` field.

| You type | Meaning |
|---|---|
| `firewall-drop0` | legacy-suffixed name of a command declared in `ossec.conf` |
| `firewall-drop` | same command, unsuffixed — try this if the suffixed form errors |
| `!my-script.sh` | a **script** name; the platform sets `custom: true` automatically |

If Wazuh answers *"command not found"*, the name doesn't match `ossec.conf`.
Preflight (button in the UI) tells you whether the endpoint is reachable and
whether agents exist, but it cannot enumerate declared command names — that
check is on you.

## 3. Stock scripts you can map

| Action | Linux/macOS | Windows | Reads from the alert |
|---|---|---|---|
| Block an IP | `firewall-drop`, `firewalld-drop`, `host-deny`, `route-null`, `pf`, `ipfw`, `npf` | `netsh`, `route-null` | `alert.data.srcip` |
| Disable an account | `disable-account` | — | `alert.data.dstuser` |
| Isolate a host | **none** | **none** | — |

> **There is no host-isolation script in stock Wazuh.** `isolate_host` is
> therefore left **unmapped by default** and will be refused with a clear
> message rather than quietly falling back to blocking an IP — those are not the
> same thing, and pretending otherwise would misrepresent what was done to a
> customer's environment. To enable it, write a custom AR script and map it
> (e.g. `!isolate-host.sh`). When the target isn't an IP, the resolved agent's
> IP is used in `srcip` so firewall-style scripts don't silently no-op.

## 4. Safety guards (run before anything leaves the platform)

| Guard | Refuses |
|---|---|
| Reserved ranges | RFC1918, loopback, link-local, CGNAT, multicast, TEST-NET, broadcast — unless *Allow private IPs* is ticked |
| Customer allowlist | any IP or CIDR you list (gateways, DNS, VPN concentrators) |
| Own infrastructure | the Wazuh API / Indexer host itself |
| Protected hosts | wildcard patterns, e.g. `dc-*`, `esxi-*` |
| Protected accounts | defaults to `root`, `administrator`, `admin`, `svc-backup`, `breakglass` |
| Rate limit | more than *N* executions per hour per customer |
| Agent resolution | **hard stop** if the target host can't be matched to a specific agent |

That last one matters most: Wazuh applies an active response to **every agent**
when `agents_list` is omitted. The platform therefore never sends a request
without a resolved agent id — an unresolved target is refused, not broadened.

## 5. Rolling back

Wazuh reverses stock AR automatically after `<timeout>`; the API exposes no
explicit undo. So the Revert button:

- runs your **custom undo command** if one is mapped (`revertCommands`), or
- records a manual reversal and prints the exact command to run, e.g.
  `iptables -D INPUT -s 45.9.148.12 -j DROP`

## 6. Recommended rollout

1. Configure `ossec.conf`, restart the manager.
2. Fill in the Wazuh API URL + user under **Tenants → Integrate**.
3. Leave mode on **`dry_run`**. Approve a real containment and read the payload
   and resolved agent in the execution log.
4. Fill in protected hosts, protected accounts and the IP allowlist. Be generous.
5. Only then switch to **`live`**, with `maxPerHour` low (3–5) at first.
6. Review the execution log and audit trail daily.

## 7. Troubleshooting

| Symptom | Cause |
|---|---|
| `agent_unresolved` | the alert's host doesn't match any agent `name`/`ip` |
| `api_not_configured` | Wazuh API URL/user empty for this tenant |
| `wazuh_error` HTTP 400 | command name not declared in `ossec.conf` |
| HTTP 401/403 | API user lacks the `active-response:command` permission |
| `reserved_ip` | target is internal — intended; tick *Allow private IPs* only if you truly mean it |
| Executes but nothing changes | script not present on the **agent**, or the agent OS has no matching binary |
