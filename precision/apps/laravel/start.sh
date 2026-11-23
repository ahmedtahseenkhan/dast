#!/bin/sh
set -e
touch database/database.sqlite
php artisan key:generate --force -q
php artisan migrate:fresh --seed --force -q
php artisan config:cache -q
php artisan route:cache -q
php artisan view:cache -q
chown -R www-data:www-data storage bootstrap/cache database
php-fpm -D
exec nginx -g 'daemon off;'
