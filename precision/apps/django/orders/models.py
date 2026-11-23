import uuid

from django.conf import settings
from django.db import models


class Order(models.Model):
    public_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    customer = models.CharField(max_length=100)
    status = models.CharField(max_length=10, choices=[(s, s) for s in ("open", "shipped",
                                                                       "closed")])
    placed = models.DateField()
    note = models.TextField(blank=True)

    class Meta:
        ordering = ["id"]
