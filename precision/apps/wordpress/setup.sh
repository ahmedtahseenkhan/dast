#!/bin/sh
# Install WordPress with WP-CLI as its handbook describes: two subscribers (peers), an
# editor's posts with comments open, pretty permalinks. Nothing else is changed.
set -e
for i in $(seq 1 60); do wp db check --quiet >/dev/null 2>&1 && break; sleep 2; done
if ! wp core is-installed 2>/dev/null; then
  wp core install --url=http://127.0.0.1:27326 --title="Precision" --admin_user=siteadmin \
     --admin_password="Precision-Admin-9" --admin_email=admin@example.com --skip-email
  wp user create alice alice@example.com --role=subscriber --user_pass=Precision-Pass-1
  wp user create bob bob@example.com --role=subscriber --user_pass=Precision-Pass-2
  wp user create editor editor@example.com --role=editor --user_pass=Precision-Editor-9
  for n in 1 2 3 4 5; do
    wp post create --post_type=post --post_status=publish --post_author=4 \
       --post_title="Shipping update $n" --post_content="Order shipping news, part $n."
  done
  wp post create --post_type=page --post_status=publish --post_title="Contact" \
     --post_content="Write to us."
  wp rewrite structure '/%postname%/'
fi
# WordPress's standard rewrite block (WP-CLI cannot detect mod_rewrite from a container).
cat > /var/www/html/.htaccess <<'HT'
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
HT
