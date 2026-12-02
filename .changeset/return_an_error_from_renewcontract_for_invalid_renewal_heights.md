---
default: major
---

# Return an error from RenewContract for invalid renewal heights

`RenewContract` now returns an error if the renewal would not expire after both the tip height and the existing contract.
