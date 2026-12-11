SAST study kit - 12 vulnerable/safe Spring Boot endpoint pairs, 4 free SAST tools

Run in your GitHub Codespace terminal:
  1. Drag sast-full.zip into the Codespace Explorer (left panel).
  2. In the terminal:   python3 -m zipfile -e /workspaces/*/sast-full.zip ~ && bash ~/sast-full/run_all.sh
  3. Wait 10-20 minutes. At the end, results.zip appears in the Explorer: right-click it > Download.

What it does:
  Step 1  builds the Spring Boot application (Java 21)
  Step 2  attacks every vulnerable (V) and safe (S) endpoint to create the ground truth
  Step 3  SpotBugs 4.9.3 + FindSecBugs 1.13.0, default settings
  Step 4  PMD (maven-pmd-plugin 3.26.0), default rule set
  Step 5  Semgrep, p/java rule set
  Step 6  SonarQube Community in Docker, default Sonar way profile
  Step 7  recall and precision per tool -> results/summary.txt, matrix.csv, findings.csv
