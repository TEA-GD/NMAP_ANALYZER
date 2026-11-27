# Nmap Analyzer

Windows inventory for TCP ports, detected services, and nginx versions reported by HTTP endpoints. Each run appends observations to SQLite and saves the original Nmap XML.

## Setup

1. Install Python 3, Nmap for Windows, and curl 7.84 or later. Use a Windows PC that can reach the approved targets.
2. Copy `targets.example.csv` to `targets.csv` and replace the examples with your URLs. Put one full HTTP or HTTPS URL on each line. The `url` header is optional for a URL-only list. An optional `ip` column pins a URL to that address. With a blank IP, the script resolves the URL hostname and checks each returned IP.
3. From the project folder, validate the target list and then run the inventory.

   ```powershell
   py -3 .\inventory.py --check-targets
   py -3 .\inventory.py
   ```

The first command reads the CSV and resolves DNS. The second probes the URLs and scans each unique IP across all 65,535 TCP ports. Review the resolved addresses when defining your scan scope. The script runs Nmap one IP at a time with a 50-probes-per-second ceiling on port scanning. Allow roughly 22 minutes or more per IP, including extra time for retransmissions and service detection. Use `--nmap` and `--curl` to supply full executable paths if auto-detection fails.

## Weekly schedule

Create a weekly task in Windows Task Scheduler. Set the program to the full path of `python.exe` and the arguments to the quoted full path of `inventory.py`. Find the Python path with:

```powershell
py -3 -c "import sys; print(sys.executable)"
```

Run the task under an account that can reach the internal network, resolve internal DNS, and write to the project folder. If VPN access requires an interactive session, run the task while that user is signed in. Set overlapping runs to **Do not start a new instance** and allow enough time for the target list. Run the task once manually from Task Scheduler and verify that it records a new database run.

## Results

- `inventory.db` records runs, individual port states and service fingerprints, summarized port counts, URL observations, and errors.
- `scans/<run-id>/` contains raw Nmap XML.
- A reported nginx version reflects what the endpoint disclosed. The installed package version should be confirmed through host inventory when making patch decisions.
- Exit status 1 indicates one or more failed observations or a setup error. An interrupted run can be identified by its empty finish timestamp.
