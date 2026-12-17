# Answering a questionnaire, RFP or auditor

The skill's rule is "do not report we are quantum-safe". This is what you can
say instead. Every claim below is one a team can actually substantiate, and the
honesty is the selling point: the people reading these have seen the
alternative.

## What you can truthfully claim, once it is true

- **Key establishment.** "Our public endpoints negotiate hybrid post-quantum
  key exchange (X25519MLKEM768), verified by handshake on <date>. Internal
  service-to-service and database connections are at <state>."
- **Inventory.** "We maintain a cryptographic inventory covering <scope>,
  regenerated on each release." A CBOM, if you produce one, is the artefact.
- **Risk basis.** "We rank cryptographic assets by data secrecy lifetime
  against harvest-now-decrypt-later exposure, separately from authentication
  exposure." This is the sentence that signals you understand the problem.
- **Plan.** "Items not yet migrated are tracked with named owners and dates;
  our current milestones are <dates>."
- **Dependencies.** "Where migration depends on a vendor or a standards body,
  that is recorded with the dependency named." Naming the blocker is stronger
  than implying you control it.

## What you cannot claim

- **"We are quantum-safe" or "quantum-proof."** Nothing is, the phrase has no
  testable meaning, and a reader who knows the subject will discount everything
  else on the page.
- **A post-quantum certificate chain for a public website.** At this skill's
  last snapshot the CA/Browser Forum had not enabled ML-DSA for publicly
  trusted TLS certificates. Check before you write either the claim or the
  denial — and note S/MIME is a separate story.
- **Compliance with a standard that does not yet exist**, or with FIPS
  validation your library has not got. Validation lags features, often by a lot.
- **That your vendors are covered**, unless they said so in writing and you
  kept the date.

## Shape of the answer

Three or four sentences: what is done and verified, what is in progress with
dates, what is blocked and on whom, and when the position is next reviewed.
Attach the date you checked. A questionnaire answer with a date and a named gap
reads as a team in control; a confident "yes" reads as a team that has not
looked.

If the questionnaire offers only yes/no, answer the box and add the
qualification in the comment field. Where there is no comment field, answer to
the most specific true statement you can make and expect the follow-up — that
follow-up is a better conversation than the one that starts after a "yes" is
found to be wrong.

## If this arrives before any work has been done

That is the common case and it is survivable. "We have begun a cryptographic
inventory; our public endpoints already negotiate hybrid post-quantum key
exchange through <CDN/platform>; our plan and milestones will be available by
<date>" is both true and better received than silence or bravado. Then do the
inventory, because the next questionnaire will ask for the plan.
