<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model
{
    protected $fillable = ['note'];

    protected function casts(): array
    {
        return ['placed' => 'date'];
    }
}
