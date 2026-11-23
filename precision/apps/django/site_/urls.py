from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import path
from django.views.generic import RedirectView
from orders import views

urlpatterns = [
    path("", RedirectView.as_view(url="/orders/")),
    path("admin/", admin.site.urls),
    path("accounts/login/", auth_views.LoginView.as_view(), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("orders/", views.order_list, name="orders"),
    path("orders/<int:pk>/", views.order_detail, name="order"),
    path("orders/<int:pk>/edit/", views.order_edit, name="order-edit"),
    path("search/", views.search, name="search"),
    path("api/orders/", views.api_orders, name="api-orders"),
    path("api/orders/<uuid:public_id>/", views.api_order, name="api-order"),
]
