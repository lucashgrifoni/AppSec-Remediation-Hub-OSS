# VEX

`arh ingest file --source vex --format json --path samples/vex.json` imports declarations. Run `arh normalize --run latest` and `arh declarations` to inspect them.

Each relation keeps its original raw ID, delivery, product, version, stated issuer, date and justification when supplied. The reader accepts a single product, OpenVEX-style product lists and CycloneDX-style affected references. Incomplete declarations remain visible with missing fields. Candidate groups share a vulnerability and product identifier. Multiple states for the same simple product and version can flag a conflict. Version ranges remain for human review.

The Hub grants no issuer authority. Declarations cannot create remediation tasks, approve exceptions, close groups or suppress work. JSON risk reports include the review list and IDs of any historical declaration groups excluded from active work. Existing raw records are retained.

## Review an OpenVEX statement

In a fresh workspace, run the following from the checkout.

```sh
arh init
arh ingest file --source vex --format json --path samples/openvex.json
arh normalize --run latest
arh declarations
```

The [OpenVEX](https://github.com/openvex/spec) example describes a fictional
service. Example Lab states that the vulnerable code is absent. The product
identifier is `pkg:generic/demo-service@1.0.0`. The Hub keeps the original
statement pending review. This input alone produces no tasks.
The bundled demo continues to use `samples/vex.json` to exercise the
single-product input format.
