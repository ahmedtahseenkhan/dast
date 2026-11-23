<x-app-layout>
    <x-slot name="header"><h2 class="font-semibold text-xl">Search</h2></x-slot>
    <div class="p-6">
        <form method="GET" action="{{ route('search') }}"><input name="q" value="{{ $q }}"><button>Go</button></form>
        <p>{{ $results->count() }} result(s) for "{{ $q }}"</p>
        <ul>@foreach ($results as $o)<li>{{ $o->customer }}</li>@endforeach</ul>
    </div>
</x-app-layout>
