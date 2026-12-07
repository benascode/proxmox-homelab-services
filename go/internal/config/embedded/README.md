The release workflow copies `config/infrastructure.yml` and
`config/opnsense-config.xml` into this directory before it builds
`pvelabctl`, so every release binary carries the declaration and OPNsense
configuration of its tag. `pvelabctl` uses them only when it runs outside the
repository; local builds without the copies need the checkout.
