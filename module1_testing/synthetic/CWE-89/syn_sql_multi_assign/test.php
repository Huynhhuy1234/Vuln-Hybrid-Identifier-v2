<?php
$id = $_REQUEST['id'];
$clause = ' WHERE id=' . $id;
$sql = 'SELECT * FROM t' . $clause;
mysqli_query($db, $sql);
