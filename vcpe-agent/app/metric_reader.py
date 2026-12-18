#!/usr/bin/env python3                                     
import os                                                   
import logging
import math
from datetime import timezone                                                                   # compare metric timestamp with current UTC time
from influxdb_client import InfluxDBClient                                                      # InfluxDB 2.x Python client


class MetricReader:
    def __init__(self):
        self.influx_url = os.environ["INFLUX_URL"]             
        self.influx_token = os.environ["INFLUX_TOKEN"]         
        self.influx_org = os.environ["INFLUX_ORG"]              
        self.influx_bucket = os.environ["INFLUX_BUCKET"]     
        self.client = InfluxDBClient(url=self.influx_url, token=self.influx_token, org=self.influx_org)      # create InfluxDB client
                                                                  
        self.query_api = self.client.query_api()                                               # object used to run Flux queries
        self.min_complete_periods = 3                                                          # Minimum completed UP and DOWN periods before the MTTF/MTTR (MTBF) method is used

    # =====================================================================================
    # Return empty/stale metric when there is no valid metric
    # =====================================================================================
    def _empty_metric(self, reason):
        return {
            "latency_ms": None,                                                      
            "jitter_ms": None,                                                        
            "loss_percent": None,                                                    
            "bandwidth_kbps": None,                                         
            "timestamp": None,    
            "metric_timestamps": {},                              # Individual metric timestamps
            "source": "influxdb",                                                     
            "reason": reason}

    # =====================================================================================
    # Metric object expected by agent.py
    # =====================================================================================
    def _build_metric(self, values, timestamp, reason="metric read from influxdb"):
        if timestamp is None:                                                            
            return self._empty_metric("metric timestamp missing")                                   # if InfluxDB returned no timestamp, return stale metric

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return {                                                                                    # return latest values from InfluxDB
            "latency_ms": values.get("latency_ms"),                                     
            "jitter_ms": values.get("jitter_ms"),                                       
            "loss_percent": values.get("loss_percent"),                             
            "bandwidth_kbps": values.get("available_bandwidth_kbps"),        
            "timestamp": timestamp.isoformat(),                                        
            "reason": reason,
            "source": "influxdb"}
    # =====================================================================================
    # Generic function to read latest metric from InfluxDB
    # =====================================================================================
    def _get_latest_metric(self, measurement, tags):
        if not tags:
            return self._empty_metric("metric tags missing")
    
        tag_filters = ""
    
        for tag_name, tag_value in tags.items():
            if tag_value is None or tag_value == "":
                return self._empty_metric(f"{tag_name} missing")
    
            tag_filters += f'  |> filter(fn: (r) => r["{tag_name}"] == "{tag_value}")\n'
    
        flux = f'''
    from(bucket: "{self.influx_bucket}")
      |> range(start: -5m)
      |> filter(fn: (r) => r["_measurement"] == "{measurement}")
    {tag_filters}  |> filter(fn: (r) =>
          r["_field"] == "latency_ms" or
          r["_field"] == "jitter_ms" or
          r["_field"] == "loss_percent" or
          r["_field"] == "available_bandwidth_kbps")
      |> group(columns: ["_field"])
      |> sort(columns: ["_time"])
      |> last()
    '''
        try:
            tables = self.query_api.query(org=self.influx_org, query=flux)
    
            values = {}
            metric_timestamps = {}
            latest_timestamp = None
    
            for table in tables:
                for record in table.records:
                    field_name = record.get_field()
                    field_value = record.get_value()
                    record_time = record.get_time()
    
                    try:
                        field_value = float(field_value)
    
                        if not math.isfinite(field_value) or field_value < 0:
                            field_value = None
                        elif field_name == "loss_percent" and field_value > 100:
                            field_value = None
    
                    except (TypeError, ValueError):
                        field_value = None
    
                    values[field_name] = field_value                                                # Latest value of each metric
                    metric_timestamps[field_name] = (record_time.isoformat())                     # Individual metric timestamp
    
                    if latest_timestamp is None or record_time > latest_timestamp:
                        latest_timestamp = record_time
    
            if not values:
                return self._empty_metric(f"no metric found for {measurement} with tags={tags}")
    
            metric = self._build_metric(values, latest_timestamp)
            metric["metric_timestamps"] = metric_timestamps
            return metric
    
        except Exception as e:
            logging.exception("Failed to read metric from InfluxDB "  "measurement=%s tags=%s: %s", measurement, tags, e)
    
            return self._empty_metric("influxdb query failed")
        
    # =====================================================================================
    # Read underlay traffic-class metric and dependebility using flow_id/fwmark 
    # =====================================================================================
    def get_flow_metric(self, flow_id, wan_link_name):
        return self._get_latest_metric(
            measurement="sdwan_flow_metrics",
            tags={"flow_id": str(flow_id), "wan_link": str(wan_link_name) })

    # =====================================================================================
    # Read overlay tunnel metric and get dependability
    # =====================================================================================
    def get_tunnel_metric(self, name):    
        return self._get_latest_metric(                                                      # read real tunnel metric from InfluxDB
            measurement="sdwan_tunnel_metrics",                                             # tunnel metric measurement
            tags={"tunnel_id": str(name)} )                                                       # tunnel metric is identified by tunnel_id, for example wg01
            
    # =====================================================================================
    # Dependability calculations
    # =====================================================================================
    def get_wan_dependability(self, flow_id, wan_link, window_hours=24):
    
        return self._get_path_dependability(
            path_type="wan-link",
            path_id=wan_link,
            flow_id=flow_id,                              # Traffic-class-specific history
            window_hours=window_hours)                    # Historical observation period
                
    def get_tunnel_dependability(self, tunnel_id, window_hours=24):
        return self._get_path_dependability(
            path_type="tunnel",                                          
            path_id=tunnel_id,                                                                              
            window_hours=window_hours)                                          # Historical observation period

    def _get_path_dependability(self, path_type, path_id,  flow_id=None, window_hours=24):
        records = self._query_path_history(
            path_type=path_type,
            path_id=path_id,
            flow_id=flow_id,                              # Required for underlay history
            window_hours=window_hours )
        return self._calculate_dependability(records)     # Calculate historical statistics
                                    
    def _query_path_history(self, path_type, path_id, flow_id=None, window_hours=24):
        if path_type == "wan-link":
            if flow_id is None:
                return []
            measurement = "sdwan_flow_metrics"
    
            extra_filter = (
                f'and r["flow_id"] == "{flow_id}" '
                f'and r["wan_link"] == "{path_id}"')
    
        elif path_type == "tunnel":
            measurement = "sdwan_tunnel_metrics"
            extra_filter = (f'and r["tunnel_id"] == "{path_id}"')
        else:
            return []
    
        query = f'''
            from(bucket: "{self.influx_bucket}")
              |> range(start: -{window_hours}h)
              |> filter(fn: (r) =>
                  r["_measurement"] == "{measurement}"
                  and r["_field"] == "loss_percent"
                  {extra_filter}
              )
              |> group()
              |> sort(columns: ["_time"])
        '''
        try:
            tables = self.query_api.query(query=query, org=self.influx_org)
            records = []
    
            for table in tables:
                for record in table.records:
                    try:
                        loss = float(record.get_value())
                        if not 0 <= loss <= 100:
                            path_up = -1                  # UNKNOWN: invalid measurement
                        elif loss == 100:
                            path_up = 0                   # DOWN: complete packet loss
                        else:
                            path_up = 1                   # UP: path is reachable
                    except (TypeError, ValueError):
                        path_up = -1                      # UNKNOWN: invalid measurement
    
                    records.append({
                        "timestamp": record.get_time(),
                        "path_up": path_up })
            return records
    
        except Exception as e:
            logging.exception("Failed to read path history from InfluxDB " "path_type=%s path_id=%s flow_id=%s: %s", path_type, path_id, flow_id, e)
            return []

    def _calculate_dependability(self, records):
        total_up_time = 0.0                               # Cumulative observed uptime
        total_down_time = 0.0                             # Cumulative observed downtime
    
        up_durations = []                                 # Complete continuous UP periods
        down_durations = []                               # Complete continuous DOWN periods
    
        failure_count = 0                                 # Number of UP -> DOWN transitions
        period_start = None                               # Start of a complete period
    
        records = sorted(records, key=lambda record: record["timestamp"])    
        # =====================================================================================
        # Identify cumulative durations and complete UP/DOWN periods
        # =====================================================================================  
        for previous, current in zip(records, records[1:]):
            previous_state = previous["path_up"]
            current_state = current["path_up"]
    
            previous_time = previous["timestamp"]
            current_time = current["timestamp"]
    
            interval_seconds = (current_time - previous_time).total_seconds()
    
            if interval_seconds <= 0:
                period_start = None
                continue
            # ------------------------------------------------------------------
            # Exclude intervals with UNKNOWN observations
            # ------------------------------------------------------------------
            if previous_state not in (0, 1) or current_state not in (0, 1):
                period_start = None
                continue
            # ------------------------------------------------------------------
            # Calculate cumulative UP and DOWN durations
            # ------------------------------------------------------------------
            if previous_state == 1:
                total_up_time += interval_seconds
    
            elif previous_state == 0:
                total_down_time += interval_seconds
    
            # ------------------------------------------------------------------
            # Identify completed continuous UP and DOWN periods
            # ------------------------------------------------------------------
            if previous_state != current_state:
                if previous_state == 1 and current_state == 0:
                    failure_count += 1                                                                           # Detect a new failure
                    if period_start is not None:
                        up_durations.append((current_time - period_start).total_seconds())                      # Store complete UP period
                elif previous_state == 0 and current_state == 1:
                    if period_start is not None:
                        down_durations.append((current_time - period_start).total_seconds())                        # Store complete DOWN period
    
                period_start = current_time               # Start the next period
    
        # =====================================================================================
        # Total valid observation duration
        # =====================================================================================
        observation_seconds = (total_up_time + total_down_time)
    
        history_sufficient = observation_seconds > 0
    
        # =====================================================================================
        # Mean Time To Failure
        # =====================================================================================
        mttf = (sum(up_durations) / len(up_durations) if up_durations else None)
    
        # =====================================================================================
        # Mean Time To Repair
        # =====================================================================================
        mttr = ( sum(down_durations) / len(down_durations) if down_durations else None)
    
        # =====================================================================================
        # Mean Time Between Failures
        # =====================================================================================
        mtbf = ( mttf + mttr if mttf is not None and mttr is not None  else None)
    
        # =====================================================================================
        # Observed availability
        # =====================================================================================
        observed_availability = (total_up_time / observation_seconds
            if history_sufficient
            else None)

        observed_failure_frequency = (failure_count / observation_seconds                # Observed failure frequency (always use for consistent failover ranking)
            if history_sufficient
            else None)

        use_mtbf_method = (                                                               # MTBF method is used only with enough completed UP and DOWN periods
            mtbf is not None and mtbf > 0
            and len(up_durations) >= self.min_complete_periods
            and len(down_durations) >= self.min_complete_periods)
    
        # =====================================================================================
        # Select availability calculation method
        # =====================================================================================
        if use_mtbf_method:
            availability = mttf / mtbf                   # Preferred MTTF/MTTR calculation
            availability_method = "mttf-mttr"
    
        elif history_sufficient:
            availability = observed_availability        # Fallback observed availability
            availability_method = "observed"
    
        else:
            availability = None
            availability_method = None
    
        # =====================================================================================
        # Select failure frequency calculation method
        # =====================================================================================
        if use_mtbf_method:
            failure_frequency = 1.0 / mtbf                                                        # Preferred MTBF-based frequency
            frequency_method = "mtbf"
    
        elif history_sufficient:
            failure_frequency = observed_failure_frequency                                            # Fallback observed frequency
    
            frequency_method = "observed"
    
        else:
            failure_frequency = None
            frequency_method = None
    
        # =====================================================================================
        # Return historical dependability statistics
        # =====================================================================================
        return {
            "availability-percent": (
                availability * 100.0
                if availability is not None
                else None
            ),
    
            "availability-method": availability_method,
    
            "observed-availability-percent": (
                observed_availability * 100.0
                if observed_availability is not None
                else None
            ),
    
            "mttf-seconds": mttf,
            "mttr-seconds": mttr,
            "mtbf-seconds": mtbf,
    
            "failure-frequency": failure_frequency,
            "failure-frequency-method": frequency_method,
            "observed-failure-frequency": observed_failure_frequency,
    
            "failure-count": failure_count,
            "observation-seconds": observation_seconds,
            "complete-up-periods": len(up_durations),
            "complete-down-periods": len(down_durations),
            "history-sufficient": history_sufficient }
  
    # =====================================================================================
    # Close InfluxDB client
    # =====================================================================================
    def close(self):
        self.client.close()                                                             # close InfluxDB client connection cleanly
