# FMI Layered Standard References (FMI-LS-REF)

[![Build Specification](https://github.com/modelica/fmi-ls-ref/actions/workflows/build-ls-ref.yml/badge.svg)](https://github.com/modelica/fmi-ls-ref/actions/workflows/build-ls-ref.yml)

This repository contains a current prototype draft for the FMI Layered
Standard References (FMI-LS-REF) based on the [Functional Mock-up Interface][FMI]
3.0 standard for the exchange of simulation models.
Note that this draft is being worked on actively, and thus is subject to change without notice.
It is now developed by the MAP-COORD project and shall be written in a way that makes it applicable to
models following the Modelica, FMI and SSP standards. Note that due to this recent change, some documentation
may be outdated. 

The schema files are in [schema](schema): the manifest schema, the reusable integrity schema for
checksums and signatures, and Schematron rules for what XML Schema cannot express.
[tools](tools) contains a non-normative reference checker for checksums, tree digests and signatures;
`python tools/test_fmi_ls_ref_integrity.py` checks the examples (requires `lxml` and `signxml`).

This is currently not normative, nor is this document to be considered
officially endorsed by the Modelica Association or other involved
organisations prior to official adoption.

The [FMI 3.0 Layered Standard References (FMI-LS-REF)][spec] is currently maintained on
[GitHub][githubspec] and is published [here][spec]. It is based on
the [FMI][] standard.

[FMI]: https://fmi-standard.org/
[githubspec]: docs/index.adoc
[spec]: https://modelica.github.io/fmi-ls-ref/main/
