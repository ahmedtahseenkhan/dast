<x-app-layout>
    <x-slot name="header"><h2 class="font-semibold text-xl">Dashboard</h2></x-slot>
    <div class="p-6">
        <a href="{{ route('orders.index') }}">Orders</a> ·
        <a href="{{ route('search') }}">Search</a> ·
        <a href="{{ route('orders.data', ['status' => 'open', 'from' => '2026-01-01', 'to' => '2026-12-31', 'limit' => 10]) }}">Open orders (JSON)</a>
    </div>
</x-app-layout>
