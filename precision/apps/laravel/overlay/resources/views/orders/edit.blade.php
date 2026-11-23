<x-app-layout>
    <x-slot name="header"><h2 class="font-semibold text-xl">Edit {{ $o->customer }}</h2></x-slot>
    <div class="p-6">
        <form method="POST" action="{{ route('orders.update', $o->id) }}">
            @csrf @method('PUT')
            <textarea name="note">{{ old('note', $o->note) }}</textarea>
            <button>Save</button>
        </form>
    </div>
</x-app-layout>
