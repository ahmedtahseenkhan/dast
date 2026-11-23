<x-app-layout>
    <x-slot name="header"><h2 class="font-semibold text-xl">{{ $o->customer }}</h2></x-slot>
    <div class="p-6"><p>{{ $o->status }} · {{ $o->placed->toDateString() }}</p><p>{{ $o->note }}</p>
        <a href="{{ route('orders.edit', $o->id) }}">Edit</a></div>
</x-app-layout>
