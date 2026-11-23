<?php

namespace Database\Seeders;

use App\Models\User;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        $users = [];
        foreach ([['Alice', 'alice@example.com', 'Precision-Pass-1'],
                  ['Bob', 'bob@example.com', 'Precision-Pass-2']] as [$name, $email, $password]) {
            $users[] = User::create(['name' => $name, 'email' => $email,
                'password' => Hash::make($password)])->forceFill(['email_verified_at' => now()]);
            end($users)->save();
        }
        $rows = [];
        for ($i = 1; $i <= 60; $i++) {
            $rows[] = ['public_id' => (string) Str::uuid(), 'user_id' => $users[$i % 2 ? 0 : 1]->id,
                'customer' => "Customer $i", 'status' => ['open', 'shipped', 'closed'][$i % 3],
                'placed' => now()->setDate(2026, 1, 1)->addDays($i * 5)->toDateString(),
                'created_at' => now(), 'updated_at' => now()];
        }
        DB::table('orders')->insert($rows);
    }
}
