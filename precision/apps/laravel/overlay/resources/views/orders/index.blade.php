<x-app-layout>
    <x-slot name="header"><h2 class="font-semibold text-xl">Orders</h2></x-slot>
    <div class="p-6">
        <form method="GET" action="{{ route('orders.index') }}">
            <input name="q" value="{{ request('q') }}">
            <select name="status"><option value="">any</option>
                @foreach (['open', 'shipped', 'closed'] as $s)<option>{{ $s }}</option>@endforeach
            </select>
            <input type="date" name="from" value="{{ request('from') }}">
            <input type="date" name="to" value="{{ request('to') }}">
            <button>Filter</button>
        </form>
        @if ($errors->any())<p>{{ $errors->first() }}</p>@endif
        <table>
            @foreach ($orders as $o)
                <tr><td><a href="{{ route('orders.show', $o->id) }}">{{ $o->customer }}</a></td>
                    <td>{{ $o->status }}</td><td>{{ $o->placed->toDateString() }}</td></tr>
            @endforeach
        </table>
        {{ $orders->links() }}
    </div>
</x-app-layout>
