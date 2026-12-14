# ALTREND .NET Header Auditor

**Version 1.2.0 — Initial Public Release**

ALTREND .NET Header Auditor is a lightweight, open-source Windows desktop tool for assessing HTTP security headers and cookie security attributes. It helps developers, application security professionals and cybersecurity learners identify potential configuration improvements, with remediation guidance tailored to ASP.NET Core and IIS.

Built using C#, Windows Forms and .NET 10, the application runs locally without a database or third-party package dependencies. It can assess authorized websites, internal applications and localhost development environments.

## Key features

* HTTP and HTTPS response header assessment with color-coded findings.
* Security header value checks, rather than presence checks alone.
* ASP.NET Core and IIS-specific remediation guidance.
* Cookie attribute assessment, including Secure, HttpOnly, SameSite and Partitioned.
* Configurable User-Agent and optional redirect following.
* Bounded same-host and www-counterpart redirects, subject to host, port and protocol restrictions.
* Requested URL, final URL, HTTP status and redirect history.
* HTML report export with selected sensitive values redacted.
* Baseline configuration count for successful final responses, not a vulnerability score.

## Supported security headers

|Header|Assessment|
|-|-|
|Strict-Transport-Security (HSTS)|HTTPS applicability and max-age baseline|
|Content-Security-Policy (CSP)|Heuristic script restrictions and framing checks|
|X-Content-Type-Options|nosniff configuration|
|X-Frame-Options|Framing policy and CSP context|
|Referrer-Policy|Recognized policy values|
|Permissions-Policy|Camera, microphone and geolocation restrictions|
|Server|Server information disclosure review|
|X-Powered-By|Technology information disclosure|
|Cross-Origin-Opener-Policy (COOP)|Context-dependent informational review|
|Cross-Origin-Embedder-Policy (COEP)|Context-dependent informational review|
|Cross-Origin-Resource-Policy (CORP)|Context-dependent informational review|
|X-XSS-Protection|Legacy browser filter review|
|Set-Cookie|Individual cookie security attributes|

## Application Screenshots

### Main Application Interface

![Main Application Interface](screenshots/main-interface.png)

### Security Assessment Results

![Security Assessment Results](screenshots/security-assessment.png)

### Response Headers and Redirect History

![Response Headers](screenshots/response-headers.png)

### Exported HTML Assessment Report

![HTML Assessment Report](screenshots/html-report.png)


## System requirements

* Windows with support for .NET 10.
* [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) to build and run from source.
* Network access to the authorized target (or a running local web application).

## Installation and running from source

1. Select **Code > Download ZIP** on this repository.
2. Extract the downloaded archive.
3. Open Command Prompt or PowerShell in the folder containing `HeaderAuditor.csproj`.
4. Run the following commands:

```shell
dotnet build
dotnet run
```

Alternatively, open `HeaderAuditor.csproj` in a version of Visual Studio that supports .NET 10 and Windows Forms, and run the project.

## How to use

1. Enter the HTTP or HTTPS URL of an application you own or are authorized to assess.
2. Optionally customize the User-Agent or disable redirect following.
3. Click **Analyze** and confirm authorization.
4. Review the findings in the **Assessment** tab. Select a row to view its remediation guidance.
5. Open **Response headers / redirects** to inspect response diagnostics.
6. Click **Export HTML** to save the report locally when export is available.

## Understanding the results

|Status|Meaning|
|-|-|
|Configured|Meets the implemented check's baseline criteria|
|Missing|The assessed header was not observed|
|Review|Configuration requires further investigation|
|Informational|Context-dependent observation|
|Not observed|Optional or legacy header was not detected|
|Not applicable|Check does not apply to the response|

The baseline count covers six primary header checks, excluding checks marked not applicable. It is not a security grade or vulnerability score.

## Initial Validation

Version 1.2.0 has undergone initial functional testing on Windows across multiple publicly accessible websites with varying HTTP security header configurations.

The following functionalities were successfully validated:

* HTTP security header detection and assessment.
* HTTP redirect handling and destination tracking.
* Content Security Policy analysis in the tested cases.
* Cookie security attribute assessment.
* Sensitive cookie value redaction.
* HTML assessment report generation.
* Comparison of observed headers with existing security header analysis tools during initial development.

The results were consistent with the observed HTTP responses during testing. Comprehensive edge-case testing has not been completed.

## Limitations and responsible usage

* Assess only systems you own or have explicit permission to test.
* This tool performs single-URL HTTP GET requests and does not crawl applications, execute JavaScript or analyze response bodies.
* Missing headers and cookie attributes are observations, not confirmed vulnerabilities. Remediation must consider application requirements.
* CSP assessment is heuristic, not a complete policy validator.
* Results can vary with CDN behavior, location, request headers and time.
* Redirect following is limited to five hops within the permitted host and port scope; HTTPS downgrades are blocked by design. Blocked redirects, redirect loops and other error-handling edge cases have not been comprehensively tested.
* Unsuccessful or incomplete HTTP response assessments withhold findings and baseline counts. Connection failures may prevent report export.
* TLS certificate validation remains enabled; response cookies are not reused.
* Cookie values, CSP nonces, URL query values and selected response headers are redacted by design. Review reports manually before sharing, as other sensitive information may remain.
* This tool is not a replacement for comprehensive vulnerability assessment or penetration testing.

## Author

**Trinadh Babu Tata**  
Founder \& CTO — ALTREND Labs LLP  
Certified Ethical Hacker (CEH)  
Website: [altrendlabs.in](https://altrendlabs.in)



## License

Distributed under the [MIT License](LICENSE).

