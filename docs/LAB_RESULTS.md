# Lab results

Measured on 27 December 2026 in our own lab: 16 small containers on a network without a way out. 3 rounds per version, nmap 7.993. All 3 rounds gave the same findings for every version.

What each device runs, and what should be found, is in [`lab/expected.csv`](../lab/expected.csv). That list was committed before the first scan. The raw results are in `lab/results/`. How the lab works is in [`EXPLAIN.md`](EXPLAIN.md), Phase 3.

## Summary

There are 13 risky services to find: 10 on TCP and 3 on UDP. Seven devices must stay quiet.

| | 4.2.0 | 4.3.0 | After the fix |
|---|---|---|---|
| **Found without anyone asking** (Quick, plus UDP from 4.3.0) | 3 of 13 | 11 of 13 | 11 of 13 |
| TCP only, Quick scan | 3 of 10 | 9 of 10 | 9 of 10 |
| TCP only, Deep scan | 3 of 10 | 8 of 10 | 9 of 10 |
| UDP scan | does not exist | 2 of 3 | 2 of 3 |
| False alarms, Quick / Deep | 1 / 2 | 1 / 1 | 1 / 1 |
| Devices wrongly called "down", Quick / Deep | 8 / 7 | 0 / 0 | 0 / 0 |
| Correct incidents opened and closed again in rounds 2 and 3 | none | **MQTT, every round** | none |
| Hint for the old Apache 2.4.49 | no | yes | yes |

"After the fix" is 4.3.0 plus the MQTT fix below. It is not released yet.

## What we missed

| Service | 4.2.0 | 4.3.0 | Why |
|---|---|---|---|
| Redis on port 47379 | missed | missed | No scan looks at that port. Looking at all 65,535 ports would take much longer |
| TFTP (UDP 69) | missed | missed | It does not answer nmap's question, so the port counts as unknown. An ordinary TFTP client did get an answer |
| MQTT (1883), Deep scan | missed | **missed, a bug** | See below |
| Redis, Memcached, MQTT on their usual ports | missed | found | 4.2.0 did not scan these ports |
| Telnet on 8000, FTP on 8888, Redis on 8081 | missed | found | 4.2.0 looked only at the port number and called all three a web page |
| SNMP and Memcached on UDP | missed | found | 4.2.0 had no UDP scan |

## False alarms

| Device | 4.2.0 | 4.3.0 |
|---|---|---|
| Web page on port 23 | "Telnet", High | correct: a web page |
| Web page on port 9200 | "Elasticsearch database", High (Deep) | "Normally Elasticsearch database, not confirmed", High (Quick and Deep) |

The second one is still wrong in 4.3.0, and it now shows up in the automatic Quick scan too, because that scan looks at the port now. Elasticsearch itself also answers like a web page, so we chose to warn and say "not confirmed" instead of staying silent.

Port 23 that is open but says nothing opens an incident in every version. We count it apart, because nobody can know what it is. From 4.3.0 the text says "not confirmed".

## The bug the lab found in 4.3.0

A Quick scan recognised MQTT and opened a correct incident. The next Deep scan closed it, and the next Quick scan opened a new one, every time.

**Cause:** in a Deep scan, an nmap script replaces the service name with the text the broker sends about itself, here "mosquitto version 2.1.4". Our rule looks for "mqtt". No test had found this, because we had never scanned a real broker.

**Fix:** such text is now stored as the product, and the service stays "mqtt" (`parser.py`, tests in `test_matching.py`). Measured again after the fix: the Deep scan found MQTT in all 3 rounds, and no incident was closed or opened again. A broker that describes itself in one word without a version is still not recognised in a Deep scan.

## Scan time

Seconds for all 16 devices, 6 at a time, middle value of 3 rounds:

| Scan | 4.2.0 | 4.3.0 | After the fix |
|---|---|---|---|
| Quick | 47.2 | 47.4 | 47.4 |
| Deep | 202.2 | 215.6 | 215.5 |
| UDP | does not exist | 27.6 | 27.6 |

One device that drops every packet took 5.5 seconds in the 4.2.0 Quick scan and 7.7 in 4.3.0. In a Deep scan it took 24.1 and 25.3 seconds.

## What these results do not show

- **We built the lab and the rules ourselves**, so the lab contains the kinds of cases we thought of. 11 of 13 is a result for this lab, not for every network.
- Containers on one PC answer very fast. Wi-Fi, real cameras, routers and printers will be slower and may behave differently.
- nmap ran on Linux inside the lab. The app uses the same version on Windows.
- Emails, the web page and the pings are covered by the tests, not by the lab.

## Repeat it

```bat
docker compose -f lab/compose.yaml up -d --build
.venv\Scripts\python lab/measure.py
docker compose -f lab/compose.yaml down --rmi all --volumes
```

The last line removes only the lab.
