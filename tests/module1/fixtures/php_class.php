<?php
namespace App;
class Handler {
    public $field;
    public function go($value) {
        $this->sink($value);
    }
    public function sink($value) {
        system($value);
    }
}
