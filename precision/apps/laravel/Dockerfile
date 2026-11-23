# The official skeleton and Breeze, installed as their docs say; then the orders area.
FROM composer:2 AS skeleton
WORKDIR /app
# The current release: every Laravel 11 release is blocked by security advisories.
RUN composer create-project laravel/laravel . --no-interaction --prefer-dist \
 && composer require laravel/breeze --dev --no-interaction \
 && (php artisan breeze:install blade --no-interaction; true) \
 && test -f resources/views/auth/login.blade.php && test -f vendor/autoload.php
COPY overlay/ /app/

FROM node:20-alpine AS assets
WORKDIR /app
COPY --from=skeleton /app /app
RUN npm install --no-audit --no-fund && npm run build

FROM php:8.5-fpm-alpine
RUN apk add --no-cache nginx
WORKDIR /app
COPY --from=assets /app /app
COPY nginx.conf /etc/nginx/http.d/default.conf
COPY start.sh /start.sh
ENV APP_ENV=production APP_DEBUG=false
EXPOSE 8000
CMD ["/start.sh"]
