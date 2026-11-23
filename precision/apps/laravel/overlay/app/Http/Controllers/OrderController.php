<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

/** Orders, the Laravel way: validated input, Eloquent, every query scoped to the user. */
class OrderController extends Controller
{
    private const FILTERS = [
        'q' => 'nullable|string|max:100',
        'status' => 'nullable|in:open,shipped,closed',
        'from' => 'nullable|date',
        'to' => 'nullable|date',
    ];

    public function index(Request $request)
    {
        $data = $request->validate(self::FILTERS + ['page' => 'nullable|integer|min:1']);
        $orders = $this->query($request, $data)->paginate(20)->withQueryString();

        return view('orders.index', compact('orders'));
    }

    public function data(Request $request)
    {
        $data = $request->validate(self::FILTERS + [
            'limit' => 'nullable|integer|min:1|max:100',
            'offset' => 'nullable|integer|min:0|max:10000',
        ]);
        $items = $this->query($request, $data)
            ->skip($data['offset'] ?? 0)->take($data['limit'] ?? 20)
            ->get(['public_id', 'customer', 'status', 'placed']);

        return response()->json(['items' => $items]);
    }

    public function show(Request $request, string $order)
    {
        return view('orders.show', ['o' => $this->owned($request, $order)]);
    }

    public function edit(Request $request, string $order)
    {
        return view('orders.edit', ['o' => $this->owned($request, $order)]);
    }

    public function update(Request $request, string $order)
    {
        $o = $this->owned($request, $order);
        $o->update($request->validate(['note' => 'nullable|string|max:500']));

        return redirect()->route('orders.show', $o->id);
    }

    public function search(Request $request)
    {
        $q = (string) ($request->validate(['q' => 'nullable|string|max:100'])['q'] ?? '');
        $results = $q === '' ? collect() : Order::where('user_id', $request->user()->id)
            ->where('customer', 'like', '%'.$q.'%')->limit(20)->get();

        return view('orders.search', compact('q', 'results'));
    }

    private function owned(Request $request, string $id): Order
    {
        return Order::where('user_id', $request->user()->id)->findOrFail($id);
    }

    private function query(Request $request, array $d)
    {
        return Order::where('user_id', $request->user()->id)
            ->when($d['q'] ?? null, fn ($q, $v) => $q->where('customer', 'like', '%'.$v.'%'))
            ->when($d['status'] ?? null, fn ($q, $v) => $q->where('status', $v))
            ->when($d['from'] ?? null, fn ($q, $v) => $q->whereDate('placed', '>=', $v))
            ->when($d['to'] ?? null, fn ($q, $v) => $q->whereDate('placed', '<=', $v))
            ->orderBy('id');
    }
}
