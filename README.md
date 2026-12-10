# LinkLens

LinkLens checks a website link for common phishing warning signs. Paste an address to check its HTTPS scheme and URL structure and look up its DNS records. Each result explains which checks passed, which found warning signs, and which could not be verified.

The report shows the actual host, protocol, and port. It flags links that contain addresses for other hosts in their query values and shows separate IPv4 and IPv6 lookup results. You can copy the plain-text report, download it as a text file, or revisit the last five scans until you refresh or close the page. Reports and recent scans omit URL paths, query values, fragments, and credentials. When a query contains another web address, the report shows only its hostname.

Enter an **Official domain** to compare the scanned hostname with a domain you already trust. An exact match is shown separately from a subdomain or a different domain. The comparison stays in the browser and is included in the report.

Select **Copy defanged address** to share a suspicious destination in plain text, such as `hxxps[:]//example[.]com`. The copied text includes the scheme, hostname, and any nonstandard port. Paths, query strings, fragments, and credentials are omitted.

Choose Select **Choose QR image**  to read a QR code from a PNG, JPEG, or WebP image up to 10 MB. LinkLens puts the decoded address in the scan field for review. The image stays on your device, and scanning starts when you select **Scan link**. QR decoding uses [jsQR 1.4.0](https://github.com/cozmo/jsQR) under the [Apache 2.0 license](vendor/jsQR-LICENSE.txt).

LinkLens downloads the [Phishing URL Blocklist](https://gitlab.com/malware-filter/phishing-filter) and checks for exact hostname matches and specific pages in the browser. A page match compares the hostname, path, and query string. The feed request contains no scanned hostname or URL, and the report shows the match type without printing the scanned path or query. The feed is published by Malware Filter and its filters are licensed under [CC BY-SA 4.0](https://gitlab.com/malware-filter/phishing-filter#license). For a separate reputation check, use the Google Safe Browsing link shown in the results.

LinkLens runs in the browser without a build step, backend, or API key. The DNS lookup sends only the hostname to Google Public DNS. The checker never opens the submitted website. These checks cannot establish whether a page is safe.

## Run locally

From the repository directory, run:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Live DNS checks require an internet connection.

## Host on GitHub Pages

If GitHub Pages is available for your repository, open **Settings → Pages**, select **Deploy from a branch**, and choose **main** and **/(root)**. GitHub will show the deployed URL in the Pages settings. Check the Pages visibility before sharing the URL.
