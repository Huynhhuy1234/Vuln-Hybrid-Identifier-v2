--
-- Alter for table `#__vikappointments_service`
--

ALTER TABLE `#__vikappointments_service`
MODIFY `level` int(6) DEFAULT 1 COMMENT 'the access view level';

--
-- Alter for table `#__vikappointments_option`
--

ALTER TABLE `#__vikappointments_option`
MODIFY `level` int(6) DEFAULT 1 COMMENT 'the access view level';

--
-- Alter for table `#__vikappointments_gpayments`
--

ALTER TABLE `#__vikappointments_gpayments`
MODIFY `level` int(6) DEFAULT 1 COMMENT 'the access view level';

--
-- Alter for table `#__vikappointments_package`
--

ALTER TABLE `#__vikappointments_package`
MODIFY `level` int(6) DEFAULT 1 COMMENT 'the access view level';