#!/usr/bin/env bash
# SAST study: build the app, verify all 12 pairs by attacking them, scan with four tools, score the results.
# Usage (in the Codespace terminal):  bash run_all.sh
set -u
cd "$(dirname "$0")"
ROOT=$(pwd)
RES="$ROOT/results"
RAW="$RES/raw"
rm -rf "$RES"
mkdir -p "$RAW"
LOG="$RES/run.log"
: > "$LOG"
say() { echo -e "\n>>> $*" | tee -a "$LOG"; }
ok() { echo "    OK: $*" | tee -a "$LOG"; }
warn() { echo "    WARNING: $*" | tee -a "$LOG"; }

java_major() { java -version 2>&1 | grep -oE 'version "[0-9]+' | grep -oE '[0-9]+$'; }

# ---------------------------------------------------------------- 0. tools
say "Step 0/7: checking Java 21, Maven, Python and Docker"
if [ "$(java_major 2>/dev/null)" != "21" ]; then
  for d in "${SDKMAN_DIR:-/nonexistent}"/candidates/java/21* /usr/local/sdkman/candidates/java/21* "$HOME"/.sdkman/candidates/java/21* /usr/lib/jvm/*21*; do
    if [ -x "$d/bin/java" ]; then export JAVA_HOME="$d"; export PATH="$d/bin:$PATH"; break; fi
  done
fi
if [ "$(java_major 2>/dev/null)" != "21" ]; then
  for f in "${SDKMAN_DIR:-/usr/local/sdkman}/bin/sdkman-init.sh" /usr/local/sdkman/bin/sdkman-init.sh "$HOME/.sdkman/bin/sdkman-init.sh"; do
    if [ -f "$f" ]; then set +u; source "$f"; set -u; break; fi
  done
  if type sdk >/dev/null 2>&1; then
    ID=$(sdk list java 2>/dev/null | grep -oE '21\.[0-9.]+-tem' | head -1)
    if [ -n "$ID" ]; then
      echo "    installing Java $ID (one time, about 1 minute)" | tee -a "$LOG"
      set +u; yes n | sdk install java "$ID" >> "$LOG" 2>&1; sdk use java "$ID" >> "$LOG" 2>&1; set -u
    fi
  fi
fi
JM=$(java_major 2>/dev/null)
if [ "$JM" = "21" ]; then ok "Java 21"; else warn "Java $JM is used (Java 21 not found). SpotBugs may fail on Java 25 or newer."; fi
if ! command -v mvn >/dev/null 2>&1; then
  if type sdk >/dev/null 2>&1; then set +u; yes n | sdk install maven >> "$LOG" 2>&1; set -u; fi
fi
command -v mvn >/dev/null 2>&1 && ok "$(mvn -v 2>/dev/null | head -1)" || { warn "Maven not found, stopping."; exit 1; }
command -v python3 >/dev/null 2>&1 && ok "$(python3 --version)" || { warn "python3 not found, stopping."; exit 1; }
command -v docker >/dev/null 2>&1 && ok "Docker available" || warn "Docker not found: SonarQube will be skipped."

# ---------------------------------------------------------------- 1. build
say "Step 1/7: building the Spring Boot application (first run downloads libraries, 1-3 minutes)"
if mvn -B -DskipTests package >> "$LOG" 2>&1; then
  ok "target/sast-full.jar built"
else
  warn "Build failed. Last lines of results/run.log:"; tail -25 "$LOG"; exit 1
fi

# ---------------------------------------------------------------- 2. ground truth
say "Step 2/7: attacking every vulnerable and safe endpoint (ground truth)"
mkdir -p data && echo "public file" > data/public.txt
java tools/Gen.java "$RAW/date.ser" >> "$LOG" 2>&1
env -u ADMIN_PASSWORD java -jar target/sast-full.jar > "$RAW/app.log" 2>&1 &
APP=$!
for i in $(seq 1 90); do
  curl -s -o /dev/null http://localhost:8080/internal/secret && break
  sleep 1
done
(cd tools && python3 verify.py "$RAW/date.ser" "$RES/verification.csv") 2>&1 | tee -a "$LOG"
kill "$APP" >/dev/null 2>&1; wait "$APP" 2>/dev/null

# ---------------------------------------------------------------- 3. SpotBugs + FindSecBugs
say "Step 3/7: SpotBugs 4.9.3 with FindSecBugs 1.13.0 (default settings)"
if mvn -B compile spotbugs:spotbugs >> "$LOG" 2>&1 && [ -f target/spotbugsXml.xml ]; then
  cp target/spotbugsXml.xml "$RAW/"; ok "SpotBugs report saved"
else
  warn "SpotBugs did not produce a report (see results/run.log)"
fi

# ---------------------------------------------------------------- 4. PMD
say "Step 4/7: PMD via maven-pmd-plugin 3.26.0 (default rule set)"
if mvn -B pmd:pmd >> "$LOG" 2>&1 && [ -f target/pmd.xml ]; then
  cp target/pmd.xml "$RAW/"; ok "PMD report saved"
else
  warn "PMD did not produce a report (see results/run.log)"
fi

# ---------------------------------------------------------------- 5. Semgrep
say "Step 5/7: Semgrep with the p/java rule set (default settings)"
export PATH="$HOME/.local/bin:$PATH"
if ! command -v semgrep >/dev/null 2>&1; then
  echo "    installing Semgrep (one time)" | tee -a "$LOG"
  python3 -m pip install --user -q semgrep >> "$LOG" 2>&1 || python3 -m pip install --user -q --break-system-packages semgrep >> "$LOG" 2>&1
fi
if command -v semgrep >/dev/null 2>&1; then
  semgrep scan --config p/java --json --output "$RAW/semgrep.json" src/main/java >> "$LOG" 2>&1
  [ -s "$RAW/semgrep.json" ] && ok "Semgrep report saved" || warn "Semgrep did not produce a report (see results/run.log)"
else
  warn "Semgrep could not be installed"
fi

# ---------------------------------------------------------------- 6. SonarQube
say "Step 6/7: SonarQube Community (default Sonar way profile)"
SONAR=http://localhost:9000
sonar_scan() {
  command -v docker >/dev/null 2>&1 || return 1
  if docker ps -a --format '{{.Names}}' | grep -qx sonarqube; then
    docker start sonarqube >> "$LOG" 2>&1
  else
    echo "    downloading and starting SonarQube (one time, 2-4 minutes)" | tee -a "$LOG"
    docker run -d --name sonarqube -p 9000:9000 -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true sonarqube:community >> "$LOG" 2>&1 || return 1
  fi
  echo "    waiting for SonarQube to be ready" | tee -a "$LOG"
  for i in $(seq 1 120); do
    curl -s "$SONAR/api/system/status" | grep -q '"status":"UP"' && break
    sleep 5
  done
  curl -s "$SONAR/api/system/status" | grep -q '"status":"UP"' || { warn "SonarQube did not start"; return 1; }

  TOKEN="${SONAR_TOKEN:-}"
  if [ -z "$TOKEN" ]; then
    if curl -s -u admin:admin "$SONAR/api/authentication/validate" | grep -q '"valid":true'; then
      PW="Sast-Study-$(date +%s)-Aa1!"
      curl -s -u admin:admin -X POST "$SONAR/api/users/change_password" \
        --data-urlencode login=admin --data-urlencode previousPassword=admin --data-urlencode "password=$PW" >> "$LOG" 2>&1
      echo "$PW" > "$ROOT/.sonar_admin_password"
      echo "    new SonarQube admin password saved in .sonar_admin_password" | tee -a "$LOG"
    elif [ -f "$ROOT/.sonar_admin_password" ]; then
      PW=$(cat "$ROOT/.sonar_admin_password")
    else
      read -r -s -p "    Type your SonarQube admin password (the one you set in October) and press Enter: " PW; echo
    fi
    TOKEN=$(curl -s -u "admin:$PW" -X POST "$SONAR/api/user_tokens/generate" --data-urlencode "name=sast-full-$(date +%s)" \
      | python3 -c 'import sys,json; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)
  fi
  [ -n "$TOKEN" ] || { warn "Could not log in to SonarQube"; return 1; }

  mvn -B org.sonarsource.scanner.maven:sonar-maven-plugin:5.1.0.4751:sonar \
    -Dsonar.host.url="$SONAR" -Dsonar.token="$TOKEN" -Dsonar.projectKey=sast-full >> "$LOG" 2>&1 || { warn "Sonar scanner failed"; return 1; }
  TASK=$(grep -oE 'ceTaskId=.*' target/sonar/report-task.txt | cut -d= -f2)
  for i in $(seq 1 60); do
    curl -s -u "$TOKEN:" "$SONAR/api/ce/task?id=$TASK" | grep -qE '"status":"(SUCCESS|FAILED|CANCELED)"' && break
    sleep 3
  done
  curl -s -u "$TOKEN:" "$SONAR/api/issues/search?components=sast-full&ps=500" > "$RAW/sonar_issues.json"
  curl -s -u "$TOKEN:" "$SONAR/api/hotspots/search?projectKey=sast-full&ps=500" > "$RAW/sonar_hotspots.json"
  echo "SonarQube $(curl -s "$SONAR/api/server/version")" >> "$RES/versions.txt"
  return 0
}
if sonar_scan; then ok "SonarQube issues and hotspots saved"; else warn "SonarQube step skipped or failed"; fi

# ---------------------------------------------------------------- 7. score
say "Step 7/7: scoring"
{
  java -version 2>&1 | grep -v Picked | head -1
  mvn -v 2>/dev/null | head -1
  echo "Semgrep $(semgrep --version 2>/dev/null)"
  echo "SpotBugs 4.9.3 (spotbugs-maven-plugin 4.9.3.0), FindSecBugs 1.13.0, maven-pmd-plugin 3.26.0"
} >> "$RES/versions.txt"
(cd tools && python3 score.py "$RES") 2>&1 | tee "$RES/summary.txt" | tee -a "$LOG"
cat "$RES/versions.txt" | tee -a "$LOG"
python3 -m zipfile -c "$ROOT/results.zip" "$RES" >/dev/null 2>&1
WS=$(ls -d /workspaces/*/ 2>/dev/null | head -1)
if [ -n "$WS" ]; then cp "$ROOT/results.zip" "$WS" && WHERE="results.zip in the Explorer (left panel)"; else WHERE="$ROOT/results.zip"; fi
say "DONE. Right-click $WHERE > Download, and send the file to Claude."
