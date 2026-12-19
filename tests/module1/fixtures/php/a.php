<?php
require 'b.php';
function entry() {
    $command = $_GET['cmd'];
    helper($command);
}
