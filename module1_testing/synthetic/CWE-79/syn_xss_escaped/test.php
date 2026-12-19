<?php
$input = $_GET['q'];
echo htmlspecialchars($input, ENT_QUOTES, 'UTF-8');
