<?php
$id = $_GET['id'];
$sql = 'SELECT * FROM t WHERE id=' . $id;
mysqli_query($db, $sql);
