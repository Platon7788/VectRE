# FLAG-1: undefined flags in the lift oracle

This compares the handwritten oracle and iced-x86 1.22.0 by name for CF, PF,
AF, ZF, SF, DF, and OF. It audits both bitnesses of the supported, intrinsic,
and hint catalogs plus explicit shift/rotate forms. Only the instruction
the coverage fixture actually tests is decoded; any trailing target NOP is
scaffolding. Dynamic CL is a separate form: agreement of the two static
masks is not a claim about a particular runtime CL value. No guest runs in
this census.

Every case is evaluated before equivalent observations are merged by
`(bitness, Code, encoded count form)`. Conflicting masks for one key fail the
test. The initial census was 1,742 observations, 1,105 variants and 337/384
distinct x86/x64 codes. The 31 exact disagreements are in
`flag-disagreements.tsv`; changed masks, new or stale entries, duplicate
entries and going over the ceiling fail the test. An iced bit outside the
oracle's domain is reported as an outside mask, never silently dropped.

## Reasons

The [Intel SDM Vol. 2B, RCL/RCR](https://cdrdv2-public.intel.com/929354/253667-093-sdm-vol-2b.pdf#page=543)
separates rotation length (`(imm8 & 31) mod 9` or `mod 17`) from the OF
condition in the operation pseudocode, which uses the masked count before
that modulo. The oracle follows that more conservative OF rule for these
forms; iced's immediate specialization uses the effective ring count.

- **SDM-RCL-FULL-RING:** imm8 9 on byte and 17 on word are whole rings, so
  iced reports no undefined flags. Intel's prose says a zero-bit rotate
  affects no flags, while the pseudocode's masked-count OF condition does
  not explicitly exempt a full ring. The oracle still excludes OF. This is
  a documented conservative comparison choice, not a measured hardware
  difference or a waiver for any other flag.
- **SDM-RCL-MASKED-COUNT:** imm8 10 on byte and 18 on word rotate the data and
  carry by one step after modulo. iced reports no undefined OF for that
  effective count. The SDM pseudocode uses the pre-modulo masked count for
  OF; it is not one in these rows. The oracle therefore excludes OF.

## Vendor distinction

- **SDM-APM-BT-ZF:** For BT/BTC/BTR/BTS, the
  [Intel SDM Vol. 2A](https://cdrdv2-public.intel.com/929353/253666-093-sdm-vol-2a.pdf#page=231)
  lists ZF as preserved; the [AMD APM Vol. 3, rev. 3.37](https://docs.amd.com/api/khub/documents/j44LvPXzuuXgM0WyHKQfeQ/content#page=163)
  marks ZF undefined (printed pp. 127, 129, 131, 133). iced follows Intel;
  the cross-vendor oracle treats ZF as unknown. CF is still compared, and
  PF, AF, SF, and OF are undefined on both sides. A separate exact-mask
  test pins all four mnemonics in both decoder modes. This adjusts the
  test oracle's comparison, not production lifting or any emulator result.
