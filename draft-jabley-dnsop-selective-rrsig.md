---
title: "Selective Inclusion of DNSSEC Signatures in Authoritative Responses"
abbrev: "Selective RRSIG Inclusion"
category: std
updates: 4035

docname: draft-jabley-dnsop-selective-rrsig-latest
submissiontype: IETF
number:
date:
consensus: true
v: 3
area: "Operations and Management"
workgroup: "Domain Name System Operations"
keyword:
 - dnssec
 - post-quantum
 - rrsig
venue:
  group: "Domain Name System Operations"
  type: "Working Group"
  mail: "dnsop@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/dnsop/"
  github: "ableyjoe/draft-jabley-dnsop-selective-rrsig"
  latest: "https://ableyjoe.github.io/draft-jabley-dnsop-selective-rrsig/draft-jabley-dnsop-selective-rrsig.html"

author:
 -
    fullname: Joe Abley
    organization: Cloudflare
    email: jabley@cloudflare.com

normative:
  DNSKEY-IANA:
    title: DNS Security Algorithm Numbers
    author:
      org: IANA
    target: https://www.iana.org/assignments/dns-sec-alg-numbers

informative:
  CROCKER-00:
    title: Signaling Cryptographic Algorithm Understanding in DNSSEC
    author:
      - fullname: Steve Crocker
      - fullname: Scott Rose
    date: 2008-06
    seriesinfo:
      Internet-Draft: draft-crocker-dnssec-algo-signal-00
    refcontent: Work in Progress
  INFER:
    title: "Infer, Don't Negotiate: Unilateral ML-Based Cipher Selection for DNSSEC"
    author:
      - fullname: Stefan Schmid
      - fullname: Haya Schulmann
      - fullname: Juan Vanerio
      - fullname: Michael Waidner
    date: 2026-11
    target: https://arxiv.org/abs/2612.07315
    refcontent: ACM Workshop on Hot Topics in Networks (HotNets '26)
  I-D.jabley-dnsop-pq-dnssec-transition:
    title: "A Transition Plan for Post-Quantum DNSSEC"
    author:
      fullname: Joe Abley
      organization: Cloudflare
    date: 2026
    seriesinfo:
      Internet-Draft: draft-jabley-dnsop-pq-dnssec-transition-00
    refcontent: Work in Progress
  FIPS204:
    title: Module-Lattice-Based Digital Signature Standard
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: 204
      DOI: 10.6028/NIST.FIPS.204
  FIPS205:
    title: Stateless Hash-Based Digital Signature Standard
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: 205
      DOI: 10.6028/NIST.FIPS.205

--- abstract

Signatures made with post-quantum algorithms are much larger than
those made with the classical algorithms in common use with DNSSEC.
A zone that is signed with both kinds of algorithm during a
transition produces responses that some resolvers, and some of the
networks between them and authoritative servers, cannot receive
reliably over UDP. This document allows an authoritative server to
omit some of the RRSIG records that cover an RRset in a response
sent over UDP, provided that at least one signature remains that
every conforming validator is able to use. Responses with omitted
signatures are marked with an Extended DNS Error, and are never sent
over stream transports, so that a resolver that wants every
signature can always obtain them. Zone signing requirements and
validator behaviour are unchanged. This document updates RFC 4035.

--- middle

# Introduction {#intro}

The DNS Security Extensions (DNSSEC) are described in {{!RFC9364}}.
A zone may be signed with more than one algorithm, and {{!RFC4035}}
requires that when it is, every RRset in the zone is signed with
every algorithm in the zone's apex DNSKEY RRset. {{!RFC4035}} also
requires an authoritative server to include all of the RRSIG records
covering an RRset whenever it includes that RRset in the answer or
authority section of a response, and to set the TC bit if they do
not fit.

Post-quantum signature algorithms produce signatures that are larger
than those of the classical algorithms in common use, often by one
or two orders of magnitude ({{sizes}}). A zone that is migrating from
a classical algorithm to a post-quantum algorithm is likely to be
signed with both for an extended period. During that period, most
validators are not expected to support the post-quantum algorithm.
The post-quantum signatures are of no use to those validators, but
the requirements of {{RFC4035}} oblige the authoritative server to
send them anyway.

Large responses carried over UDP are prone to IP fragmentation,
which is unreliable and has security implications {{?RFC9715}}.
Where a response does not fit in the payload size advertised by the
client, the server sets the TC bit and the client is expected to
retry over TCP {{?RFC7766}}, at the cost of additional round trips.
Some resolvers, and some networks, handle neither large UDP responses
nor TCP fallback well. Requiring every response from a dual-signed
zone to carry signatures that the receiving validator will discard
makes those failures more frequent, and increases the cost of
deploying post-quantum algorithms at all.

DNSSEC validation does not require every signature. A validator
accepts any valid path from a trust anchor to the data being
validated ({{Section 5.11 of !RFC6840}}). A response that carries
only the classical signatures for an RRset validates as secure for
any validator that supports the classical algorithm, whether or not
the post-quantum signatures are also present.

This document allows an authoritative server to omit some RRSIG
records from responses sent over UDP, subject to a constraint that
guarantees that a usable signature remains ({{server}}). The server
decides when to do this according to local policy, for example based
on a list of client networks known to have difficulty receiving large
responses ({{selection}}). Responses from which signatures were
omitted are marked with a new Extended DNS Error {{!RFC8914}}, and
signatures are never omitted from responses sent over stream
transports, so a resolver that wants every signature can always
obtain them by asking over TCP ({{resolver}}).

The rules for signing zones in {{Section 2.2 of RFC4035}} and
{{Section 5.11 of RFC6840}} are unchanged: a dual-signed zone is still
fully signed with every algorithm. Only the composition of individual
responses changes. Validator behaviour is also unchanged.

The constraint on which signatures may be omitted does not refer to
any particular algorithm, so the same mechanism remains useful later
in a transition, when post-quantum algorithms are widely supported
and the classical signatures are the ones that are no longer needed
({{phases}}). The place of this mechanism in an overall transition to
post-quantum algorithms is described in
{{I-D.jabley-dnsop-pq-dnssec-transition}}.


# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses DNS terminology defined in {{!RFC9499}}.

Validation-Mandatory Algorithm:
: A DNSSEC algorithm for which the value of the "Implement for DNSSEC
  Validation" column in {{DNSKEY-IANA}} is
  <!-- Capitalised key words quoted from IANA registries or other RFCs
       in this document are spelled with a character reference
       (&#77;UST and so on) so that they are not tagged as BCP 14 key
       words. They are quotations, not requirements of this document.
       Please do not re-tag them. -->
  "&#77;UST" {{!RFC9904}}.

Reference Algorithm Set:
: For a zone with a DS RRset in its parent, the set of algorithms
  that appear in that DS RRset. For a zone with no DS RRset, such as
  the root zone, the set of algorithms of the trust anchors published
  for that zone by its operator.

Reduced Response:
: A response from which an authoritative server has omitted one or
  more RRSIG records in accordance with this document.

Stream Transport:
: DNS over TCP {{RFC7766}}, DNS over TLS {{?RFC7858}}, DNS over QUIC
  {{?RFC9250}}, DNS over HTTPS {{?RFC8484}}, or any other transport
  for DNS messages other than UDP.


# Authoritative Server Behaviour {#server}

## Omission of RRSIG Records

When sending a response over UDP to a query with the DO bit set, an
authoritative server MAY omit one or more of the RRSIG records that
cover an RRset in the answer or authority section, provided that,
for each such RRset, the response still includes at least one RRSIG
record covering that RRset that was generated by a DNSKEY whose
algorithm is both

* a Validation-Mandatory Algorithm, and
* a member of the Reference Algorithm Set for the zone containing
  the RRset.

If no RRSIG record that satisfies both conditions covers the RRset,
no RRSIG record covering that RRset may be omitted.

The intention of this rule is that every validator conforming to
{{RFC9904}} is able to validate each RRset in a Reduced Response,
using a signature whose algorithm also appears in the chain of trust
to the zone.

Where RRSIG records are omitted from more than one RRset in the same
response, the server SHOULD retain signatures made with the same
algorithm for each RRset, so that a validator can follow a chain of
trust that uses a single algorithm.

This rule applies to every RRset in the answer and authority
sections, including the apex DNSKEY RRset, CNAME and DNAME RRsets,
and the NSEC, NSEC3 and SOA RRsets that appear in negative responses.
RRSIG records that cover RRsets in the additional section may already
be omitted under {{Section 3.1.1 of RFC4035}} and are not affected by
this document.

## Stream Transports

An authoritative server MUST NOT omit RRSIG records under this
document from a response sent over a Stream Transport. Stream
Transports do not have the size constraints that motivate this
document, and the guarantee that a full set of signatures is
available over them is what allows a resolver to choose to receive
every signature ({{resolver}}).

## The TC Bit

A Reduced Response is complete for the purposes of DNSSEC validation.
An authoritative server MUST NOT set the TC bit in a Reduced Response
solely because RRSIG records were omitted. If a Reduced Response
still does not fit within the payload size advertised by the client,
the server sets the TC bit as described in {{RFC4035}} and
{{?RFC6891}}.

## Extended DNS Error

An authoritative server that sends a Reduced Response SHOULD include
an EDNS(0) Extended DNS Error option {{RFC8914}} with the INFO-CODE
"Signatures Omitted" ({{iana}}). The EXTRA-TEXT field MAY be used to
list the algorithm numbers of the omitted signatures. Since the query
had the DO bit set, it included an OPT record, and the response can
always carry this option.

The Extended DNS Error tells the client that the response is a
Reduced Response, and that a response containing every signature is
available over a Stream Transport. It does not change the RCODE, and
a client that does not recognise the INFO-CODE can ignore it.

## Update to RFC 4035

{{Section 3.1.1 of RFC4035}} requires that when a signed RRset is
placed in the answer or authority section of a response, its RRSIG
records are also placed in that section, and that the TC bit is set
if space does not permit their inclusion.

This document updates {{Section 3.1.1 of RFC4035}} so that, for
responses sent over UDP, "its RRSIG RRs" means the RRSIG records
that cover the RRset other than any that are omitted in accordance
with {{server}} of this document. The TC bit is set only if those
remaining RRSIG records do not fit.

{{Section 2.2 of RFC4035}}, which specifies which signatures a signed
zone contains, is not updated.


# Resolver Behaviour {#resolver}

## Validators

No change to validator behaviour is required. A validator that
receives a Reduced Response validates it as it would any other
response, and accepts any valid path to a trust anchor
({{Section 5.11 of RFC6840}}).

Some validator implementations offer an option to require that
every RRset be signed with every algorithm in the zone's DS RRset.
Such checks are not consistent with {{Section 5.11 of RFC6840}}, and
will cause Reduced Responses to fail validation. Implementations that
offer such checks SHOULD apply them only to responses received over
a Stream Transport.

## Validators with a Local Algorithm Policy

A validator might adopt a local policy that requires, for zones whose
Reference Algorithm Set includes a particular algorithm, that data be
validated using that algorithm, such as the policy for post-quantum
algorithms described in
{{?I-D.jabley-dnsop-local-signing-algorithm-policy}}.

A validator with such a policy SHOULD send queries to the
authoritative servers for those zones over a Stream Transport. A
validator that sends such a query over UDP and receives a Reduced
Response, recognised either by the Extended DNS Error defined in this
document or by the absence of a signature it requires, SHOULD repeat
the query over a Stream Transport before treating the response as
bogus.

A validator that applies such a policy, sends its queries only over
UDP, and receives Reduced Responses will consider the data bogus.
This is a consequence of combining a strict local policy with a
transport that cannot reliably carry the signatures that the policy
requires, and is not a failure of the zone or the authoritative
server.

## Caching

A resolver that receives a Reduced Response caches the RRsets with
the RRSIG records it received. When it answers a client from its
cache, it can only return those RRSIG records. A validating client of
that resolver whose local policy requires an omitted signature will
not receive it.

A resolver that serves validating clients with local algorithm
policies, or that cannot know whether its clients have such policies,
SHOULD use a Stream Transport to obtain a full set of signatures for
zones whose Reference Algorithm Set includes algorithms its clients
are expected to require, or SHOULD repeat a query over a Stream
Transport on receiving the Extended DNS Error defined in this
document.


# Operational Considerations

## Selecting Responses to Reduce {#selection}

This document does not specify how an authoritative server decides
which responses to reduce, or which signatures to omit, beyond the
constraint in {{server}}. Two approaches are described here; they can
be used together.

Client allowlist:
: The server is configured with a list of client address prefixes
  from which queries are answered with Reduced Responses. The list
  might be built from observations of clients that do not complete
  TCP fallback, that repeat queries after large UDP responses, or
  that are known by other means to sit behind networks that do not
  carry large responses reliably. An allowlist can override the
  payload size that a client advertises, which is useful where that
  size is not a reliable indication of what the client can receive.

Advertised payload size:
: The server omits signatures from a response only when the full
  response would exceed the payload size advertised by the client,
  and the Reduced Response would not. This uses information the
  server already has, needs no configuration, and avoids TC fallback
  for responses that can be made to fit.

An allowlist needs to be maintained. Resolver operators change their
addressing, and a client that is wrongly listed will receive Reduced
Responses without any visible failure. During the early stages of a
transition this is usually harmless, since such a client will still
validate the response using the remaining signatures; a client that
cares about the omitted signatures can obtain them over a Stream
Transport.

## Responses That Cannot Be Reduced

The apex DNSKEY RRset of a zone signed with a post-quantum algorithm
includes the post-quantum public keys, which are themselves large for
some algorithms. Those DNSKEY records cannot be omitted: the RRSIG
records covering the DNSKEY RRset are computed over the whole RRset,
and removing any record from it would cause every signature to fail.
Only RRSIG records covering the DNSKEY RRset can be omitted under this
document. DNSKEY responses are relatively infrequent and are cached,
and TCP fallback is expected to be adequate for them.

A zone whose Reference Algorithm Set contains no Validation-Mandatory
Algorithm cannot benefit from this document.

## Phases of a Transition {#phases}

The rule in {{server}} refers to the status of algorithms in
{{DNSKEY-IANA}}, not to any particular algorithm, and its effect
changes as that status changes.

1. A zone is signed with a classical algorithm that is a
   Validation-Mandatory Algorithm and a post-quantum algorithm that
   is not. Post-quantum signatures can be omitted from responses to
   selected clients. Classical signatures cannot be omitted.

2. The post-quantum algorithm becomes a Validation-Mandatory
   Algorithm. Either set of signatures can now be omitted, and a
   server can choose to send only post-quantum signatures to clients
   known to support the post-quantum algorithm, and only classical
   signatures to clients known to have difficulty with large
   responses. A client allowlist built for the first phase identifies
   clients with size constraints, not clients that support a
   particular algorithm, and other means of classifying clients would
   be needed; these are out of scope for this document.

3. The classical algorithm is removed from the zone and its DS
   RRset, and this document no longer applies to the zone.

These correspond to phases 2 and 4 of the transition described in
{{I-D.jabley-dnsop-pq-dnssec-transition}}.

## Measurement

The Extended DNS Error defined in this document, together with the
rate at which clients repeat queries over Stream Transports after
receiving it, gives zone operators some indication of how many
resolvers want signatures that they are not receiving over UDP.


# Related Work {#related}

The size of responses from zones signed with more than one algorithm
has been recognised as a problem since EDNS(0) was first specified,
and several earlier proposals have allowed a server to send only some
of the signatures that cover an RRset. Each of them relied on the
client to say which signatures it wanted.

{{?I-D.ietf-dnsind-sigalgopt}} defined an EDNS(0) option carrying an
ordered list of algorithms, and required a server to return only the
signatures made with the first listed algorithm for which signatures
were available. Early revisions of the document that became
{{?RFC6975}} similarly had the server select signatures according to
algorithms listed by the client {{CROCKER-00}}. That behaviour was
removed during development, and {{Section 6 of RFC6975}} now says that
the options it defines &#77;UST NOT trigger any special processing on
the server, such as RRSIG filtering.
{{?I-D.huque-dnssec-alg-nego}} defined a new EDNS(0) option listing
algorithms in order of preference, explained why the option in
{{RFC6975}} could not be reused, and had the server return
signatures made with only the most preferred algorithm that it
supported. Proposals of this kind have been discussed again in the
context of post-quantum algorithms, for example to return post-quantum
signatures only to clients that ask for them.

This document differs from those proposals in that it requires no
signal from the client and no change to validators. The decision to
omit signatures is made by the authoritative server according to its
own policy ({{selection}}), and is constrained so that every
conforming validator can still validate the response ({{server}}).
Responses with every signature remain available over Stream
Transports, so a client that wants them does not need to negotiate
for them. Client signalling is discussed further in
{{client-signalling}}.

{{INFER}} describes a system in which a proxy in front of an
authoritative server removes the signatures made with one of two
algorithms from each response, without any change to clients, using
characteristics of the query to predict which algorithms the client
can validate. This document has a similar aim but specifies the
behaviour as a protocol change, leaves the choice of responses to
operator policy rather than prediction, and always retains a
signature made with an algorithm that conforming validators are
required to support.

Other work reduces response sizes by different means, and can be
used alongside this document. {{?I-D.kaizer-dnsop-ml-dsa-mtl-dnssec}}
specifies signatures in Merkle Tree Ladder mode, most of which are
short "condensed" signatures, and
{{?I-D.hdong-dnsop-ml-dsa-mtl-dnssec-sigtag-ext}} allows a client to
indicate which signed ladders it already holds so that a server can
omit them. Those mechanisms reduce the size of individual signatures
made with one algorithm, where this document omits entire RRSIG
records made with other algorithms.
{{?I-D.johani-dnsop-dnssec-alg-split}} confines a post-quantum
algorithm to a zone's key-signing keys, so that RRsets other than the
apex DNSKEY RRset carry only small signatures; it changes which
signatures a zone contains, where this document changes only which
signatures a response contains. {{?I-D.wagope-dnsop-do-bit}} proposes
that resolvers which do not validate clear the DO bit, and so receive
no signatures at all.


# Security Considerations

## Downgrade

While a classical algorithm remains in a zone's Reference Algorithm
Set, a validator that supports it will accept data validated with it,
whether or not post-quantum signatures are present
({{Section 5.11 of RFC6840}}). Any party on the path between a
resolver and an authoritative server can already remove the
post-quantum RRSIG records from a UDP response without affecting
validation, and an attacker able to forge classical signatures can
already present data that validates. An authoritative server that
omits signatures on its own initiative gives an attacker no capability
that the attacker did not already have.

A validator that wants protection against compromise of the classical
algorithm needs a local policy keyed on the zone's DS RRset
({{resolver}}) and a chain of trust that is signed with the
post-quantum algorithm from its trust anchor down
({{I-D.jabley-dnsop-pq-dnssec-transition}}). It retrieves the
signatures it requires over a Stream Transport, where this document
ensures that they are always available.

## Integrity of the Extended DNS Error

Extended DNS Errors are not authenticated by DNSSEC. An attacker can
remove the "Signatures Omitted" Extended DNS Error from a response, or
add it to one. Removing it gives the attacker nothing it could not
achieve by removing signatures. Adding it may cause a resolver to
repeat a query over a Stream Transport, which costs an extra exchange
but is otherwise harmless. Validators with a local algorithm policy
are expected to determine whether a required signature is present
from the signatures themselves, not from the Extended DNS Error.

## Amplification

A Reduced Response is smaller than the corresponding full response.
Where an authoritative server sends Reduced Responses to a client
whose source address has been spoofed, the volume of data directed at
the victim is reduced, not increased.


# IANA Considerations {#iana}

IANA is requested to assign the following code in the "Extended DNS
Error Codes" registry {{RFC8914}}:

INFO-CODE:
: TBD1

Purpose:
: Signatures Omitted

Reference:
: This document


--- back

# Signature Sizes {#sizes}

The following table gives approximate signature sizes in octets for
some classical and post-quantum algorithms, for comparison. Sizes for
post-quantum algorithms are taken from {{FIPS204}} and {{FIPS205}};
DNSSEC encodings of those algorithms may differ slightly.

| Algorithm               | Signature (octets) |
|:------------------------|-------------------:|
| ECDSA P-256 (13)        |                 64 |
| Ed25519 (15)            |                 64 |
| RSA/SHA-256, 2048 (8)   |                256 |
| ML-DSA-44               |               2420 |
| ML-DSA-65               |               3309 |
| SLH-DSA-SHA2-128s       |               7856 |
| SLH-DSA-SHA2-128f       |              17088 |
{: title="Approximate signature sizes"}

A positive response for a single RRset signed with ECDSA P-256 and
ML-DSA-44 carries roughly 2.5 KB of signatures; a negative response,
which includes signed NSEC or NSEC3 and SOA RRsets, carries several
times that. Either exceeds the 1232-octet payload size commonly
advertised by resolvers.


# Alternatives Considered

This appendix records approaches that were considered and not
adopted, so that the reasons are available to reviewers. It is
expected to be removed before publication.

## Setting TC in Reduced Responses

A server could send a Reduced Response with the TC bit set, leaving
the client to choose between using the Reduced Response and repeating
the query over TCP. {{Section 9 of ?RFC2181}} says that a client
receiving a response with TC set should ignore it and query again
using a transport that permits larger replies, and resolvers
generally do so. Setting TC would therefore cause every existing
client to fall back to TCP, and would deliver no benefit until
clients were changed. It would also give TC two meanings: that an
RRset was truncated and is unusable, and that every RRset is complete
but optional signatures were omitted. The Extended DNS Error in this
document conveys the second meaning without disturbing the first.

## Client Signalling of Supported Algorithms {#client-signalling}

A client could tell a server which algorithms it supports, and the
server could include only signatures made with those algorithms. The
DNSSEC Algorithm Understood (DAU) option {{?RFC6975}} already conveys
this information, but {{Section 6 of RFC6975}} says that it &#77;UST NOT
trigger RRSIG filtering, and it describes algorithms a client
understands rather than signatures a client wants. A new EDNS option
could be defined instead, as in {{I-D.huque-dnssec-alg-nego}}
({{related}}). Either approach depends on clients being
updated, which works against the aim of helping clients that have not
been. The approach in this document needs no client change, and
leaves client signalling available as a later addition.

## Relaxing Zone Signing Requirements

{{?I-D.ietf-dnsop-multi-alg-rules}} relaxes the requirement that a
zone be signed with every algorithm in its DS RRset, in some cases.
This document does not depend on that work. It leaves zone signing
requirements unchanged and applies only to the composition of
individual responses, and it uses the existing "Implement for DNSSEC
Validation" column in {{DNSKEY-IANA}} rather than a new
classification of algorithms.
