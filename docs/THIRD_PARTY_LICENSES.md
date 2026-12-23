# Third-party licences

Service Screener v2 2.7.0 is licensed under Apache-2.0 ([LICENSE](../LICENSE)).
The AdminLTE notice is in [NOTICE](../NOTICE).

This file lists the direct dependencies and their licences. Their own dependencies
are not listed. Made by `scripts/third_party_licenses.py`; do not edit by hand.

## Python

| Package | Version | Licence | Used by |
|---|---|---|---|
| [boto3](https://pypi.org/project/boto3/) | 1.45.5 | Apache-2.0 | Scanner |
| [botocore](https://pypi.org/project/botocore/) | 1.45.5 | Apache-2.0 | Scanner |
| [s3transfer](https://pypi.org/project/s3transfer/) | 0.19.4 | Apache Software License | Scanner |
| [packaging](https://pypi.org/project/packaging/) | 26.4 | Apache-2.0 OR BSD-2-Clause | Scanner |
| [XlsxWriter](https://pypi.org/project/XlsxWriter/) | 3.3.7 | BSD-2-Clause | Scanner |
| [netaddr](https://pypi.org/project/netaddr/) | 1.3.0 | BSD License | Scanner |
| [requests](https://pypi.org/project/requests/) | 2.34.2 | Apache Software License | Scanner |
| [openpyxl](https://pypi.org/project/openpyxl/) | 3.1.5 | MIT License | Scanner |
| [multiprocess](https://pypi.org/project/multiprocess/) | 0.70.19 | BSD License | Scanner |
| [simple-term-menu](https://pypi.org/project/simple-term-menu/) | 1.6.6 | MIT License | Scanner |
| [feedparser](https://pypi.org/project/feedparser/) | 6.0.14 | BSD-2-Clause | Scanner |
| [bleach](https://pypi.org/project/bleach/) | 6.4.0 | Apache Software License | Scanner |
| [python-dateutil](https://pypi.org/project/python-dateutil/) | 4.0.0 | BSD-3-Clause | Scanner |
| [hypothesis](https://pypi.org/project/hypothesis/) | 6.177.1 | MPL-2.0 | Scanner |
| [beautifulsoup4](https://pypi.org/project/beautifulsoup4/) | 4.15.0 | MIT License | Scanner |
| [mcp](https://pypi.org/project/mcp/) | >=1.28.0,<2 | MIT License | MCP server |
| [aws-cdk-lib](https://pypi.org/project/aws-cdk-lib/) | 2.278.0 | Apache-2.0 | Scheduler (CDK) |
| [constructs](https://pypi.org/project/constructs/) | 10.8.1 | Apache-2.0 | Scheduler (CDK) |
| [aws_solutions_constructs.aws_eventbridge_lambda](https://pypi.org/project/aws_solutions_constructs.aws_eventbridge_lambda/) | 2.107.1 | Apache-2.0 | Scheduler (CDK) |
| [aws_cdk.aws_lambda_python_alpha](https://pypi.org/project/aws_cdk.aws_lambda_python_alpha/) | 2.278.0a0 | Apache-2.0 | Scheduler (CDK) |
| [openpyxl](https://pypi.org/project/openpyxl/) | 3.1.5 | MIT License | Scheduler (Lambda) |
| [et-xmlfile](https://pypi.org/project/et-xmlfile/) | 2.0.0 | MIT License | Scheduler (Lambda) |

## JavaScript

Production `dependencies` of `cloudscape-ui/package.json`, at the versions in
`package-lock.json`. Build and test tools (`devDependencies`) are not shipped.

| Package | Version | Licence | Used by |
|---|---|---|---|
| [@cloudscape-design/collection-hooks](https://www.npmjs.com/package/@cloudscape-design/collection-hooks) | 1.0.113 | Apache-2.0 | Report UI (bundled) |
| [@cloudscape-design/components](https://www.npmjs.com/package/@cloudscape-design/components) | 3.0.1434 | Apache-2.0 | Report UI (bundled) |
| [@cloudscape-design/design-tokens](https://www.npmjs.com/package/@cloudscape-design/design-tokens) | 3.0.121 | Apache-2.0 | Report UI (bundled) |
| [@cloudscape-design/global-styles](https://www.npmjs.com/package/@cloudscape-design/global-styles) | 1.0.72 | Apache-2.0 | Report UI (bundled) |
| [react](https://www.npmjs.com/package/react) | 19.3.1 | MIT | Report UI (bundled) |
| [react-dom](https://www.npmjs.com/package/react-dom) | 19.3.1 | MIT | Report UI (bundled) |
| [react-is](https://www.npmjs.com/package/react-is) | 19.3.1 | MIT | Report UI (bundled) |
| [react-router](https://www.npmjs.com/package/react-router) | 8.5.3 | MIT | Report UI (bundled) |
| [recharts](https://www.npmjs.com/package/recharts) | 3.11.3 | MIT | Report UI (bundled) |

## Bundled in the HTML report

Vendored files in `adminlte/aws/res/`, copied into every AdminLTE report and `output.zip`.
The report also loads Ionicons 2.0.1 (MIT) from `code.ionicframework.com`; it is not shipped.

| Package | Version | Licence | Used by |
|---|---|---|---|
| [AdminLTE](https://github.com/ColorlibHQ/AdminLTE) | 3.1.0 | MIT | HTML report (`adminlte/aws/res/dist`) |
| [Bootstrap](https://getbootstrap.com/) | 4.6.0 | MIT | HTML report (`adminlte/aws/res/plugins/bootstrap`) |
| [Chart.js](https://www.chartjs.org/) | 2.9.4 | MIT | HTML report (`adminlte/aws/res/plugins/chart.js`) |
| [DataTables](https://datatables.net/) | 1.11.4 | MIT | HTML report (`adminlte/aws/res/plugins/datatables`) |
| [DataTables Bootstrap 4](https://datatables.net/) | 1.11.4 | MIT | HTML report (`adminlte/aws/res/plugins/datatables-bs4`) |
| [DataTables Buttons (includes FileSaver.js 1.3.3, MIT)](https://datatables.net/extensions/buttons/) | 2.2.2 | MIT | HTML report (`adminlte/aws/res/plugins/datatables-buttons`) |
| [DataTables Responsive](https://datatables.net/extensions/responsive/) | 2.2.9 | MIT | HTML report (`adminlte/aws/res/plugins/datatables-responsive`) |
| [Font Awesome Free](https://fontawesome.com/license/free) | 5.15.3 | Icons CC-BY-4.0, fonts OFL-1.1, code MIT | HTML report (`adminlte/aws/res/plugins/fontawesome-free`) |
| [icheck-bootstrap](https://github.com/bantikyan/icheck-bootstrap) | 3.0.1 | MIT | HTML report (`adminlte/aws/res/plugins/icheck-bootstrap`) |
| [jQuery](https://jquery.com/) | 3.6.0 | MIT | HTML report (`adminlte/aws/res/plugins/jquery`) |
| [OverlayScrollbars](https://kingsora.github.io/OverlayScrollbars/) | 1.13.0 | MIT | HTML report (`adminlte/aws/res/plugins/overlayScrollbars`) |
| [Select2](https://select2.org/) | 4.0.13 | MIT | HTML report (`adminlte/aws/res/plugins/select2`) |
