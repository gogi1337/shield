<?php

use Illuminate\Support\Facades\Route;
use Shield\Http\Controllers\NodeController;

// Mounted at /api/admin/extensions/shield: root administrators only (session
// or their account API key; application API keys are refused by the panel).
Route::get('/nodes', [NodeController::class, 'index'])->name('nodes');
Route::get('/nodes/{node:id}', [NodeController::class, 'show'])->name('nodes.view');
Route::post('/nodes/{node:id}/command', [NodeController::class, 'command'])
    ->middleware('throttle:60,1')
    ->name('nodes.command');
