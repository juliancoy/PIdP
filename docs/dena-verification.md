# Dena facial verification

Dena UBI requires an active PIdP identity with an approved in-person facial
verification. A PIdP reviewer compares the applicant's face with the photo on
an identity document. The local guided camera exercise remains available as a
research tool. A completed exercise cannot approve an account.

1. The signed-in applicant opens Dena in OrgPortal and requests a review code.
   The code expires after ten minutes and is replaced by a new request.
2. A PIdP system administrator signs in under their primary identity and opens
   the Dena reviewer controls. After meeting the applicant and checking the
   photo, they submit the code and attest to the in-person check. Recent
   authentication is required. Reviewers cannot approve their own accounts.
3. OrgPortal checks PIdP before each UBI distribution and restricts accrual and
   payout to verified canonical accounts that also meet the existing ledger
   eligibility rules. An unavailable verifier causes the tick to fail closed
   before any new accrual or payout. An unmatched ledger identity needs review
   through the established identity-linking procedure.

PIdP holds the account subject, canonical ID, reviewer ID, decision timestamps
and a hash of any outstanding review code. The code is rejected after expiry,
and its hash is cleared on approval, withdrawal, revocation, or replacement.
There is one current record per subject. Users can withdraw verification, and
recently authenticated reviewers can revoke it by canonical ID. Delete rows by
canonical ID on verified account erasure and reapply deletion and revocation
after restoring private backups. No photos, ID documents, biometric templates,
or video are submitted or stored. OrgPortal receives only the approved IDs
included in its authenticated eligibility request.

Provide an accessible in-person review appointment for applicants who cannot
use the camera exercise. This check compares a person to the presented photo.
It does not authenticate documents or deduplicate people across accounts.

Before production rollout, apply PIdP Worker migration 0017 and verify the
portal-owner service credential. For Python installations without automatic
schema creation, provision the equivalent SQLAlchemy table first. Release
PIdP before OrgPortal. Verify the end-to-end review process with synthetic
accounts and enroll recipients before enabling the payout requirement.
