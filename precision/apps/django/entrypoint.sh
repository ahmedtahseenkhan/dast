#!/bin/sh
set -e
python manage.py makemigrations orders --noinput >/dev/null
python manage.py migrate --noinput >/dev/null
python manage.py seed
exec gunicorn site_.wsgi:application --bind 0.0.0.0:8000 --workers 2
