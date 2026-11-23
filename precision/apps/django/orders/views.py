"""Views on Django's defaults: login_required, the ORM, forms that validate, and every
query scoped to the signed-in user."""

from django import forms
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.http import HttpResponseNotAllowed, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render

from .models import Order


class FilterForm(forms.Form):
    q = forms.CharField(required=False, max_length=100)
    status = forms.ChoiceField(required=False, choices=[("", "any"), ("open", "open"),
                                                        ("shipped", "shipped"),
                                                        ("closed", "closed")])
    from_date = forms.DateField(required=False)
    to_date = forms.DateField(required=False)


class NoteForm(forms.ModelForm):
    class Meta:
        model = Order
        fields = ["note"]


def _filtered(request):
    orders = Order.objects.filter(owner=request.user)
    form = FilterForm(request.GET or None)
    if form.is_valid():
        data = form.cleaned_data
        if data["q"]:
            orders = orders.filter(customer__icontains=data["q"])
        if data["status"]:
            orders = orders.filter(status=data["status"])
        if data["from_date"]:
            orders = orders.filter(placed__gte=data["from_date"])
        if data["to_date"]:
            orders = orders.filter(placed__lte=data["to_date"])
    return form, orders


@login_required
def order_list(request):
    form, orders = _filtered(request)
    page = Paginator(orders, 20).get_page(request.GET.get("page"))
    return render(request, "orders/list.html", {"form": form, "page": page})


@login_required
def order_detail(request, pk):
    return render(request, "orders/detail.html",
                  {"o": get_object_or_404(Order, pk=pk, owner=request.user)})


@login_required
def order_edit(request, pk):
    order = get_object_or_404(Order, pk=pk, owner=request.user)
    form = NoteForm(request.POST or None, instance=order)
    if request.method == "POST" and form.is_valid():
        form.save()
        return redirect("order", pk=order.pk)
    return render(request, "orders/edit.html", {"o": order, "form": form})


@login_required
def search(request):
    q = request.GET.get("q", "")[:100]
    results = Order.objects.filter(owner=request.user, customer__icontains=q)[:20] if q else []
    return render(request, "orders/search.html", {"q": q, "results": results})


def _api_user(request):
    return request.user if request.user.is_authenticated else None


def api_orders(request):
    if request.method != "GET":
        return HttpResponseNotAllowed(["GET"])
    if not _api_user(request):
        return JsonResponse({"detail": "Not authenticated"}, status=401)
    form, orders = _filtered(request)
    if form.is_bound and not form.is_valid():
        return JsonResponse({"errors": form.errors}, status=400)
    try:
        limit = min(max(int(request.GET.get("limit", 20)), 1), 100)
        offset = min(max(int(request.GET.get("offset", 0)), 0), 10_000)
    except ValueError:
        return JsonResponse({"detail": "limit and offset must be integers"}, status=400)
    items = list(orders.values("public_id", "customer", "status", "placed")
                 [offset:offset + limit])
    return JsonResponse({"items": items, "limit": limit, "offset": offset})


def api_order(request, public_id):
    if not _api_user(request):
        return JsonResponse({"detail": "Not authenticated"}, status=401)
    order = get_object_or_404(Order, public_id=public_id, owner=request.user)
    return JsonResponse({"public_id": order.public_id, "customer": order.customer,
                         "status": order.status, "placed": order.placed,
                         "note": order.note})
