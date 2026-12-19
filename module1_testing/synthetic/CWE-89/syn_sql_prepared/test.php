<?php
$id = $_GET['id'];
$stmt = mysqli_prepare($db, 'SELECT * FROM t WHERE id=?');
mysqli_stmt_bind_param($stmt, 's', $id);
mysqli_stmt_execute($stmt);
