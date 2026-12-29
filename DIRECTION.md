# Keykin direction: no public servers

Direction note, 2026-11-16. Aaron's call, written up from a conversation. Nothing in the spec
or code has been changed yet. Spec facts are from Core draft 14.26 on
`claude/keykin-spec-0b883d`, read today.

## The direction

- **Keykin does not use public FROST servers.** You sign with devices you own, or with boxes
  run by people you personally trust. If you have neither, you do not get Keykin.
- **A friend's box is fine** (Aaron, 2026-11-16). It is not a public server.
- **Coordination stays off public relays.** Devices talk over a private path: a tailnet by
  default, or a relay you run yourself.

## Why

- **Nobody has a reason to run a public FROST server.** A relay holds posts and people its
  operator cares about. A FROST server holds one opaque key piece per stranger and nothing
  else. Running one is a public good with no reward.
- **Pomegranate shows where that leads.** Its operators are client teams who run one to get
  sign-ups. On 2026-11-16 the five default operators answered `/po/info` like this:

  | Operator | Answer |
  |---|---|
  | `po.njump.me`, `po.coracle.social` | Google only |
  | `po.yakihonne.com`, `po.f7z.io`, `po.jumble.social` | 404, most likely a build older than 2026-10-05 |

  Nobody had enabled secret mode six weeks after it shipped. The "old build" reading is an
  inference from the 404, not confirmed with the operators.
- **Public relays block coordination traffic.** Damus spam-blocked Keykin's messages earlier.
- **It fits the 2026-11-10 decision.** Keykin is for Aaron and Marble, not for reach.

## The setup (settled 2026-11-16)

Aaron's words: "my devices and my box", simple and easy. This replaces the weighted version
with home and away boxes, seats, the paper and the helper that this note held earlier.

The whole thing in three lines (Aaron, 2026-11-16):

- **I have devices, and they can sign together.**
- **It is more secure than a raw nsec because most devices do not hold the full nsec.** After
  the later change below, none does unless you ask for it with a fingerprint.
- **I also have a magical login page that lives on a friend's box.**

Build tiers 1 and 2 only. Tier 3 is not being built now.

### Pieces

- **Every device holds one piece of the key. Every box holds one piece.**
- **Any two pieces sign.**
- **There are no weights and no limits.** Add as many devices and boxes as you want. A box is
  just another piece.

| Who is asking | Result |
|---|---|
| Phone plus the box | Signs |
| Two devices, no box | Signs |
| Two boxes | Signs |
| One piece alone | Nothing |

### Creating the key (changed later on 2026-11-16)

- **You scan a QR on the box.** Your device and the box make the pieces together, right then.
- **The nsec is never raw on any device.** Nobody generates it and nobody holds it. It exists
  only as pieces.
- **Falling back to the nsec needs a fingerprint.** The box then hands its piece to that
  device, and the device forms the nsec. This is the only time a whole key exists.
- **Adding a device never forms the key either.** An existing device and the box each give
  half of the newcomer's piece.

This replaces the earlier idea of a primary device that generates the nsec and keeps it, for
keys that are made new.

**A key you bring in is different (Aaron, 2026-11-17).** If you start from an nsec you already
have, the device splits it with the box and **keeps the whole nsec as the tier 1 QRST backup**.
It is how the account comes back if the pieces are lost. Forgetting it is a choice you make on
that device, and nothing else forgets it.

### Who acts as central

- **The box,** because it keeps the list of devices. Later, in tier 3, it would also
  coordinate the passkeys the other devices use.
- **No device is special.** With no primary device holding the nsec, any device with a
  fingerprint can add another.

### The box

- **One always-on machine, wherever it is.** For Aaron it is a friend's box. A second box is a later question and needs no
  new rules.
- **It never starts a signature.** It only helps a device that asks.
- **It serves the login page.** The page shows the list of devices with a Block button next
  to each.
- **Login to that page is by QRST.** Built: with relays set, the page shows a QRST sign-in code
  (the `signer-ticket` profile), a device in the account answers it, and the account's
  signature on the box's challenge logs the browser in.

### A lost phone

- **The phone's screen lock is the guard.** A locked phone is useless to a thief.
- **The box owner can block it:** log in to the box's page and press Block.
- **Aaron can block it** from any other device. That device tells the box, and the other
  devices stop helping the phone too.
- **Blocking is one press.** Unblocking or adding a device needs an approval from a device
  still in hand.
- **The box can always put it right.** A thief with an unlocked phone can block the other
  devices first. That was always true. The box owner logs in, blocks the phone and unblocks
  the rest.
- **Cycle the keys afterwards,** which makes the lost phone's piece worthless.

### What this simple version gives up

- **Box off:** a lone phone cannot sign until the box is back or a second device is awake.
- **Every device lost, first device included:** one box's piece cannot bring the account back.
  A second box can, since two boxes sign.

### Tiers

| Tier | What it is | Who it protects against | Build now? |
|---|---|---|---|
| 1. QRST | The nsec, copied between devices. Reached from tier 2 only by a fingerprint | Nobody | Yes (exists) |
| 2. Multi-device | Pieces on devices and boxes, no prompts | A stolen or hacked device, once blocked | Yes |
| 3. Fingerprint | Tier 2, plus the box wants a fingerprint before it helps | A stolen unlocked phone, and malware that cannot touch the sensor | No, later |

### Build order

1. Tier 1, QRST (exists).
2. Tier 2, devices plus the box and its login page, including the chip key so that adding or
   unblocking a device needs a fingerprint.

Stop there.

## Later: tier 3 (not being built now)

Kept for when it is wanted. Nothing in tiers 1 and 2 depends on it. Tier 3 would be a setting
on the boxes, with the same pieces as tier 2.

The chip key for account changes is **not** parked. Adding or unblocking a device needs a
fingerprint in tier 2 (Aaron, 2026-11-16), so the chip key is built with tier 2. Only the
fingerprint on everyday signing waits for tier 3.

### Where the fingerprint would be required

| Action | Tier 2 (default) | Tier 3 (opt-in) |
|---|---|---|
| Posts, likes, replies, reposts | No prompt | One fingerprint unlocks a session of about 12 hours |
| Profile, follow list, deletes, DMs | No prompt | Fingerprint each time |
| Add a device, unblock a device, change boxes, switch tiers | Fingerprint each time | Fingerprint each time |

- **Account changes need a fingerprint in every tier,** because they are how an account is
  taken for good, and they are rare.
- **The check is forced, not pretend.** The device holds a P-256 key inside its secure chip.
  The chip signs only after a fingerprint, and the box verifies that signature.
- **A FROST share cannot do this.** Phone chips do not support secp256k1 or Schnorr, so a
  share is always used in app memory.
- **Use a native chip key, not a web passkey:** fingerprint or face only, no PIN, bound to
  the phone, not synced.
- **Browser extensions** can only use a web passkey or a YubiKey, which the app labels as the
  weaker kind. The alternative is approving from the phone.
- **A device with no chip or fingerprint** signs in tier 2 but cannot approve account changes
  alone.
- **Skipped:** a fingerprint on every signature, and attestation that the key sits in a chip.

## Proposed: a permanent master (2026-11-19, not agreed yet)

**Parked: after everything else is done** (Aaron, 2026-11-19: "it is all plumbing, none of it
is important today"). Do not build any of it, or let it shape current work, until the rest of
Keykin and Marble is finished.

Written up from a conversation with Aaron on 2026-11-19. It is a proposal for his yes. Nothing
in the spec or code has changed, and where it differs from the sections above, those still
stand until he agrees.

**The idea in his words:** "if you make having any one key less useful, you win." The master
should be the thing that never changes and is very hard to steal, "harder than it probably
currently is, but not less easy to use."

### The master never changes

- **Every account gets a brand-new master,** made in pieces with the box as in "Creating the
  key". It is never whole anywhere, including for people who bring in an old nsec.
- **Cycling is the only routine rotation.** A cycle hands out fresh pieces of the same master,
  so the npub stays and every old piece becomes worthless. A lost phone, a stolen phone, a box
  you stop trusting and plain hygiene are all handled by cycling, never by moving.
- **Children live as long as the master.** They are worked out from it, so they only die in
  the disaster that kills the master, and then they are no worse off than it.
- **Using the master does not make it easier to steal.** A FROST signature never forms the
  key. What use does widen is which sites can ask for signatures, and children already narrow
  that.

### When you would move from the master

Only in these cases:

1. **Lost:** fewer than two pieces survive, so nothing can sign or cycle.
2. **Stolen:** someone gets two pieces before the first one is cycled away.
3. **Quantum:** secp256k1 breaks for everyone. Aaron's rule, 2026-11-19: "plan as if it will
   happen someday, without knowing when."

The plan is to make 1 and 2 close to impossible, not to make moving smooth. A move is
disaster recovery: start a new master and adopt what can still be proved (below).

### Harder to steal, no harder to use

- **Never whole, even after an import** (above). This is the biggest change from today, where
  an imported nsec that is the account sits whole on the phone as its tier 1 backup.
- **Cycle on a schedule, silently,** for example weekly and right after any block. A thief
  then needs two pieces from two places within the same window.
- **Optional: one recovery piece kept offline** (paper, or a friend's box), never used to
  sign. It makes "lost" nearly impossible. It widens theft a little, since any two pieces sign,
  but stealing it takes physical access. This brings back a form of the dropped paper backup,
  so it needs its own yes.
- **Everyday signing stays phone plus box, with no new taps.**

### Bringing in an old key means adopting it

- **The old nsec is not the master.** Keykin makes a new master, then the two sign for each
  other: the old key says "I'm with M", the master says "I adopt A".
- **Both notes get an OpenTimestamps proof,** so nobody can later fake an earlier link. The
  proof rests on SHA-256 and Bitcoin's proof of work, not on signatures.
- **The old key keeps its posts and followers,** and under the rule in "Creating the key" it
  stays whole on the device as the tier 1 backup until Aaron chooses to forget it.
- **The master outranks every adopted key.** It can retire a stolen one at once; posts it
  signs after the retirement are not trusted.

**Adopting only protects you if it happens before a theft.** Once a key is stolen, the thief
can sign "I'm with C" just as well. So adopting is part of importing, never an emergency step.

**One-sided changes wait.** A change both sides sign takes effect at once. A change only one
side signs waits (about 30 days) and the other side can cancel it. No answer means that side is
lost; a cancel means a theft. This matters for adopted keys, since they were once whole.

### Linking ahead to a post-quantum key

- **While EC signatures are still trusted,** the master signs a link to a post-quantum public
  key, with an OpenTimestamps proof.
- **After a break,** the signature no longer proves who made the link, but the timestamp still
  proves it existed before the break. That is the continuity.
- **The post-quantum secret stays offline and unused,** kept like the recovery piece. Threshold
  post-quantum signing is not mature, so it is one key, not pieces.
- **Keykin's only job is to have the link ready early.** Posting with that key needs a
  post-quantum scheme in Nostr itself.
- **Public children** can be linked forward the same way if they should survive too.

### Limits

- **Only Marble would honor links and retirements at first.** They are ordinary Nostr events
  other clients could learn to read; until then the protection lives in Marble plus proof shown
  by hand.
- **Accounts with no old key** have nothing to cancel a one-sided move with. A second linked key
  could be offered later.

### Open questions for this section

1. **Which key posts publicly after an import?** The old key keeps the followers; the master is
   the safer one. Proposed: keep posting as the old key, with the master standing behind it.
   This touches the rule that account servers and public joins get the master.
2. **The offline recovery piece:** wanted, and paper or a friend's box?
3. **Event kinds** for adopt, retire and the forward link. Check first for an existing draft NIP
   on key rotation by timestamped successors and match it rather than invent one.
4. **The waiting period:** 30 days, or something else.


## PARKED: a device that stays on as the box, with the account page on an nsite (2026-11-19)

**nsite research, 2026-11-20 (NIP-5A, hzrd149/nsite-gateway):** works with caveats, works with caveats. Aaron, 2026-11-20: a box with no public address (a friend's box at home: no domain, no proxy, no open port) is the starting point for most people, not a fallback. For those boxes the page must come from somewhere static and reach the box over relays, so the relay wire and a static page are needed whatever happens to the rest of this section. The caveats below are costs to design around, not reasons to skip it. The box would still need a public https door (CORS), so Keykin Login moves into the box rather than going away. The page's origin is the gateway's subdomain (or your own domain pinned to one gateway), so passkeys and storage are lost on a gateway change. And it is weaker on the page that types passwords: gateways need not check file hashes and browsers never do, the strict CSP headers are lost (frame-ancestors cannot be set from the page), and the HttpOnly session cookie becomes a token readable by script.

**Are the nsite caveats solvable? Research, 2026-11-20 (from spec knowledge; sources not fetched):** viable, so reverse proxies need not be required from day one.
- *Fixed address:* solvable. One shared page on static hosting (Cloudflare Pages) at a Keykin domain, the nsite as a mirror. One set of files for everyone, no user traffic, nothing per user: not a proxy by another name. One origin holds passkeys for any number of accounts.
- *Tampered code:* solvable with a residual risk. A plain browser trusts the static host, as with any hosted login page and as today with Keykin Login. Marble or the extension checking the page's files against Keykin's signed manifest removes it for their users.
- *Session and framing:* solvable with a residual risk. Cloudflare Pages sends real CSP, frame-ancestors and COOP headers. The session is bound to a non-extractable WebCrypto key that signs each call (DPoP-style), so a copied token is useless. Injected script could still use a live session and read a typed password, as with HttpOnly cookies.
- *Also needed:* guessing limits per account on the box (no IP to limit by), Keykin-picked relays that pass the call kind, fresh keys per page session so relays see little.

**Parked by Aaron, 2026-11-20:** the always-on box (a friend's, or your own server) is what is reliable today; a device of the user's that stays on is not. Kept here for later. Nothing was built.

Agreed in direction by Aaron on 2026-11-19 ("this sounds awesome"). Nothing in the spec or
code has changed yet. The Umbrel box stays as an option; this makes a box optional.

- **Every account has a password.** Setup always asks for one. It is how a person reaches their
  account page from any browser, so it can no longer be skipped.
- **Whatever the user owns that stays on can be the box.** Laptops sleep, and desktops sleep by
  default. What really stays on: a NAS, a Raspberry Pi, a phone on a charger, a desktop set never to
  sleep (the mini, for Aaron). That device holds its piece and does the box's job: sign-in, ask and
  approve, grants and revoke, the password verifier, the guessing limit. `keykin serve` and
  `keykin agent` already do part of it.
- **The box is the box, not also a device.** It holds one piece. If it were also one of the
  signing devices it would hold two, and could sign alone. So a phone used as the box is a spare
  phone, not the one you sign with.
- **No domain, no reverse proxy, no open port.** The box only connects out, to a relay. The
  account page sends the calls of SPEC 11.6 as NIP-44 encrypted events to the box's key and
  gets answers the same way, much like NIP-46. Devices use the same wire. Only the transport
  changes, not the calls.
- **The account page is an nsite.** The static page (`login/static/*`) is published on Blossom
  with a manifest signed by a Keykin npub and opened through any nsite gateway. The gateway gives
  https, which password sign-in and passkeys need.
- **Expect "on most of the time", not "always on".** While the box is off or asleep, any two
  devices still sign together. What stops is the account page and the box's other jobs. Keeping it
  awake is the box app's job; waking it from a request is not attempted.
- **The relays are the user's own.** The page and the box talk on the user's relays (the
  login-page pointer, else their relay list). The nsite gateway only serves the page, so changing
  gateways does not change how the page reaches the box.
- **Finding it.** The page and new devices learn the box's key and relays instead of an address,
  through the login-page pointer (SPEC 11.1), which gains a `box` tag.
- **First build:** `keykin box <relays>` on the command line, since it runs on a NAS, a Pi or the
  mini. Apps for a phone or the Mac can follow.

Open questions:

1. **Passkeys belong to the gateway's host.** Changing gateways loses them there. Password and
   device sign-in are unaffected.
2. **The gateway could serve a different page.** The manifest pins each file by hash, but a plain
   browser does not check it. Marble or the extension could.
3. **Which boxes after the command line.** A spare phone (Marble in box mode), a NAS app, Marble
   on the Mac; not decided.

## PARKED research: can the devices people use do the box's job? (2026-11-20)

**Parked by Aaron, 2026-11-20:** reaches past what phones and laptops allow today. Not researched.

Aaron, 2026-11-20: people should not be asked to leave a spare phone charging; the devices they
already use should just work. Whether that is possible is a research question. It becomes a
direction only if the research says it works. 

**The idea being tested.** No box: every device keeps the account's book (devices, sites signed in,
page sign-ins, password verifier, passkeys), synced encrypted over the user's relays. Whichever
device is on answers the account page; signing still needs two. No device holds two pieces.

**What the research must answer, each with a yes or no:**

1. **Is a second device on often enough?** Signing needs two. How often are two of a normal
   person's devices reachable at once (phone in a pocket under Android and iOS background limits,
   a laptop that sleeps)? If sign-ins mostly wait, it fails.
2. **Can phones answer at all?** Android with a foreground service probably; iOS gives an app no
   lasting background network, so an iPhone may only answer while open. Find out what really works.
3. **Can the book merge safely without a box?** Two devices changing it while apart (a block on
   one, a revoke on the other). Is there a merge rule where a block can never be undone by an older
   copy, and a stolen device cannot rewrite the book? Look at what CRDT and signed-log designs do.
4. **Do password guessing limits survive?** Without one place counting, limits are per device
   while devices cannot see each other. Is limit times device count acceptable, or is there a better
   way?
5. **What is lost if every device is lost?** The key comes back from pieces; the book may not.
6. **Prior art.** Who already does threshold signing or account state across a person's own
   devices with no server (Frost-based wallets, FROSTR/Igloo, Pomegranate, Signal's multi-device,
   Apple's iCloud Keychain)? What did they find?

**If it works, the likely code shape** (from read-only checks, 2026-11-20): one Keykin core in Rust
shared by every app (Android through UniFFI with Kotlin screens, Marble on the Mac directly, the
command line, the web as wasm), with the TypeScript tests as its bar. No bundled Node. Not to be
started before the research answers yes.

## Proposed: Marble on the Mac (2026-11-19)

Written up in `DIRECTION-MAC.md`, not agreed yet. In short: the Mac's device is the existing
Marble desktop app, made better: click the menu bar marble for the search box, sign in with
Keykin, and the same notes vault as the phone.

## Transport

- **The protocol says "an address", not "Tailscale".** A tailnet address is the default for
  Aaron's setup.
- **A private relay works just as well** against the spam-block problem, and Aaron already
  runs two.
- **Costs of a tailnet-only setup:**
  - every device must be on the tailnet with it switched on;
  - iOS allows one VPN at a time;
  - Tailscale's coordination service becomes a dependency (Headscale is the way out).
- **Websites are the catch.** A site using NIP-46 needs a relay its page can reach. A
  tailnet-only relay works only in browsers on Aaron's own devices. NIP-07 and NIP-55 need no
  relay, so the extension and the Android signer are unaffected.


## Open questions

1. **NIP-46 for websites off the tailnet.** Either a small relay exposed publicly, or accept
   that remote-signer sign-in only works on Aaron's own devices.
2. **A secure chip on the box.** Aaron wants a secure-module equivalent on boxes if there is
   one, and is not sure a TPM is it. A TPM cannot sign with the piece (no secp256k1). It can
   only seal the piece to that machine so a copied disk is useless elsewhere, and a VPS
   usually has none.

## Spec

Either cut the current spec down or call this Keykin v2. Aaron does not mind which, since git
history keeps the old one. The current spec (Core draft 14.26) is built on weights, seats,
paper and the helper, all dropped here.

## Dropped

- Weighted pieces, a threshold of 4, home and away boxes, server seats, the paper backup and
  the helper. They are in this file's history and in Core draft 14.26 if ever wanted.

## Not decided here

- Anything about Pomegranate. The login page and the upstream issue are separate questions.
