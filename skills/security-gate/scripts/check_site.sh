#!/bin/bash
B="${1%/}"; L="${2:-/login}"; bad=0
for p in .env .env.example .git/config .svn/wc.db .svn/entries composer.json composer.lock package.json \
         artisan phpunit.xml storage/logs/laravel.log "storage/logs/laravel-$(date +%F).log" \
         config/app.php routes/web.php resources/views/welcome.blade.php vendor/composer/installed.json \
         backup.sql backup.zip phpinfo.php _ignition/health-check telescope horizon public/.env \
         wp-config.php.bak wp-content/debug.log web.config appsettings.json requirements.txt \
         .next/server/server-reference-manifest.json server-status actuator/env .DS_Store; do
  c=$(curl -s -m 15 -o /dev/null -w '%{http_code}' "$B/$p")
  case $c in 200|206|500) echo "FAIL $c $p"; bad=1;; 000) echo "NO ANSWER $p"; bad=1;; *) echo "ok   $c $p";; esac
done
h=$(curl -s -m 15 -D - -o /dev/null "$B$L")
for n in strict-transport-security content-security-policy x-content-type-options x-frame-options referrer-policy; do
  grep -qi "^$n:" <<<"$h" && echo "ok   header $n" || { echo "FAIL header $n is missing"; bad=1; }
done
grep -i '^set-cookie' <<<"$h" | grep -qvi 'secure' && { echo "FAIL a cookie is not Secure"; bad=1; }
grep -i '^set-cookie' <<<"$h" | grep -qvi 'samesite' && { echo "FAIL a cookie has no SameSite"; bad=1; }
curl -s -m 15 -i -H 'X-Forwarded-Host: evil.example' "$B$L" | grep -q 'evil.example' && { echo "FAIL X-Forwarded-Host is trusted"; bad=1; }
[ $bad = 0 ] && echo "ALL OK" || echo "PROBLEMS FOUND"
