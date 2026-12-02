# LinkLens

LinkLens checks a website link for common phishing warning signs. Paste an address to check its HTTPS scheme and URL structure and look up its DNS records. Each result explains which checks passed, which found warning signs, and which could not be verified.

The report shows the actual host, protocol, and port. It flags links that contain addresses for other hosts in their query values and shows separate IPv4 and IPv6 lookup results. You can copy the plain-text report, download it as a text file, or revisit the last five scans until you refresh or close the page. Reports and recent scans omit URL paths, query values, fragments, and credentials. When a query contains another web address, the report shows only its hostname.

Enter an **Official domain** to compare the scanned hostname with a domain you already trust. An exact match is shown separately from a subdomain or a different domain. The comparison stays in the browser and is included in the report.

LinkLens runs in the browser without a build step, backend, or API key. The DNS lookup sends only the hostname to Google Public DNS. The checker never opens the submitted website. The results cover URL structure and DNS and cannot establish whether the page is safe. For a separate reputation check, use the Google Safe Browsing link shown in the results.

## Run locally

From the repository directory, run:

```sh
python3 -m http.server 8000 --bind 127.0.0.1
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000). Live DNS checks require an internet connection.

## Host on GitHub Pages

If GitHub Pages is available for your repository, open **Settings → Pages**, select **Deploy from a branch**, and choose **main** and **/(root)**. GitHub will show the deployed URL in the Pages settings. Check the Pages visibility before sharing the URL.
