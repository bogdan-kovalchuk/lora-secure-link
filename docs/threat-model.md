# Threat model

Scope: a few nodes, each pair with its own link key (ADR 0003), talking over one LoRa channel.
The attacker can receive, record, transmit and jam on that channel and can capture a node.

| Attacker | Can | Cannot |
|---|---|---|
| Eavesdropper | read the clear header of every frame: type, source, destination, session, counter, payload length, and timing, RSSI | read payloads (AES-256-GCM); learn link keys; learn the master key, which never leaves the provisioning host |
| Forger | send any bytes | produce a frame that passes the tag without the link key; change any header field of a real frame (all are authenticated, `test_every_single_bit_flip_rejected`); redirect a frame to another node (destination is authenticated) |
| Replaying attacker | record frames and send them again, at any time, also after either node resets | get any recorded frame accepted twice, also across sender and receiver resets (ADR 0002, `test_replay_*`, `test_receiver_reset_opens_no_replay_window`); reflect a node's frame back to it (`own-source`) |
| Jammer | block the channel; drop chosen frames; make a receiver lose up to `step` fresh frames by forcing its reset | be detected or prevented by this library: denial of service is out of scope |
| Node capture (one node) | read that node's link keys from flash; decrypt recorded traffic of that node's links; impersonate the node, and impersonate its peers towards it | read or forge traffic on links that do not include the captured node; recover the master key |

## Deliberately not protected

- Traffic analysis: who talks to whom, how often, how much, and when a node rebooted (the
  session field rises by one per boot).
- Denial of service: jamming, flooding with junk (the format checks before the tag keep the cost
  per junk frame small, but the channel is still blocked), forcing checkpoint writes is not
  possible without a valid tag.
- Delay: a frame held back and delivered later is accepted if nothing newer from that sender
  arrived first. Applications that care about freshness must say so in their payload (the demo
  ack names the command it answers).
- Forward secrecy: link keys are static; a captured key opens recorded traffic of that link.
- Physical attacks on a node beyond reading flash (fault injection, side channels): not
  analysed. ESP32 flash encryption would raise the cost of key extraction; the examples do not
  enable it.

## Assumptions

- Node ids are unique and each link key is installed on exactly the two nodes it names.
- Storage survives resets and never goes backwards on its own. The library survives a power
  loss during a write and the loss, decay or unreadability of one of the two slots of a record;
  a read error with no valid slot beside it stops the node, and a record with slots but no
  valid slot blocks the node (sender) or that peer (receiver). The loss of both slots or a full erase is not detectable, so an erase always comes
  with a new key generation for every link of that node (failure-modes.md).
- Mbed TLS AES-GCM is correct; the wrapper is checked against GCM specification test cases 13
  and 14 and against Python `cryptography` (vectors).
