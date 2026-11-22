# Bounded slow directory downloads

Based on crates.io tor-dirclient 0.48.0, upstream source commit
7c038125baef924a4bf287429c192c5af606f79c (crates/tor-dirclient).

`read_and_decompress` uses one timer for the entire response body, not an idle
read timer. Upstream aborts a body taking over ten seconds even when it is
making steady progress. This patch increases only that total budget to sixty
seconds. Stream opening and HTTP header timeouts, decompressed-size bounds,
response parsing and consensus validation are unchanged. Cancellation can still
drop the request immediately. MWC's 120-second bootstrap no-progress watchdog
and context-scoped Stop remain in force. A stalled source can now occupy a
request for longer; the fixed total cap prevents indefinite trickle downloads.

Backend regression tests use the production reader with an advancing mock clock:
- A body delivered in four chunks over sixteen seconds succeeds.
- The consensus HTTP request path accepts the same slow transfer (synthetic body;
  this test is about transport completion, not consensus signatures).
- A completely stalled body times out within sixty-one seconds.
- A trickling body cannot extend the total sixty-second deadline.

Before the patch the slow-body and trickle tests failed under upstream's ten-second
limit. Afterward all 24 library tests passed, including existing decompression,
size-limit and malformed-response tests. No user's actual network was reproduced:
this is a tested robustness fix for one plausible cause of the observed failures.
Arti's generic `Partial response` retirement label also covers other request errors.

Remove/review this override when upstream exposes a configurable body timeout or
adopts suitable bounded slow-download behavior. Preserve these regression tests.
