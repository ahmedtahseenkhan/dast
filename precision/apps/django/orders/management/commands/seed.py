from datetime import date, timedelta

from django.contrib.auth.models import User
from django.core.management.base import BaseCommand

from orders.models import Order


class Command(BaseCommand):
    def handle(self, *args, **options):
        Order.objects.all().delete()
        User.objects.filter(username__in=["alice", "bob"]).delete()
        alice = User.objects.create_user("alice", "alice@example.com", "Precision-Pass-1")
        bob = User.objects.create_user("bob", "bob@example.com", "Precision-Pass-2")
        start = date(2026, 1, 1)
        Order.objects.bulk_create(
            Order(owner=alice if i % 2 else bob, customer=f"Customer {i}",
                  status=("open", "shipped", "closed")[i % 3],
                  placed=start + timedelta(days=i * 5))
            for i in range(1, 61))
