# Reproduction guide

Use only a router and ASUS DDNS name that you own. Do not test other people's devices or records.

1. Record firmware string, time zone, NTP status, DDNS settings, and whether WAN administration is on.
2. Enable ASUS DDNS and let one update run.
3. Over an authorized admin session, search the syslog for process and field names. Example (redacting values):

```sh
logread | grep -E 'ddns_token|inadyn' | sed -E 's/(cusid|userticket|devicemac|devicemd5mac|ddnstoken)=[^ &]+/\1=[REDACTED]/g; s/Authorization: Basic .*/Authorization: Basic [REDACTED]/'
```

4. Note only presence or absence of each field. A successful observation is a field name appearing with a value.
5. This does not prove remote exploitation. Never publish unredacted output.
