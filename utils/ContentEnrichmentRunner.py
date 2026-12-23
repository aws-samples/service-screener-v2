"""Content enrichment step of a scan: fetch AWS content for the Cloudscape UI
and store it in Config. Moved from main.py as is."""
from utils.Config import Config
from utils.Tools import _info, _warn

ENRICHMENT_CATEGORIES = "security-reliability,ai-ml-genai,best-practices"


ENRICHMENT_TIMEOUT = 30


def run_content_enrichment(enable_enrichment, enrichment_categories, enrichment_timeout, serviceStat, contexts):
    """Fetch and process AWS content enrichment data for the Cloudscape UI"""
    if not enable_enrichment:
        _info("Content enrichment skipped (Cloudscape UI not built, or --disable-content-enrichment 1)")
        Config.set('enriched_content_data', '{"contentData": {}, "metadata": {}, "userPreferences": {}}')
        Config.set('content_enrichment_enabled', False)
        return
    
    try:
        from utils.ContentEnrichment import ContentAggregator, ContentProcessor, RelevanceEngine
        from utils.ContentEnrichment.models import UserContext
        
        detected_services = list(serviceStat.keys()) if serviceStat else []
        
        scan_findings = []
        for service, data in contexts.items():
            if 'results' in data:
                for result in data['results']:
                    if isinstance(result, dict) and result.get('status') in ['FAIL', 'WARN']:
                        scan_findings.append({
                            'service': service,
                            'category': result.get('category', 'general'),
                            'severity': result.get('status', 'INFO')
                        })
        
        user_context = UserContext(
            detected_services=detected_services,
            scan_findings=scan_findings
        )
        
        _info(f"Fetching AWS best practices and security insights (this may take 10-15 seconds)...")
        _info(f"Content enrichment: Processing {len(detected_services)} detected services...")
        
        requested_categories = [cat.strip() for cat in enrichment_categories.split(',')]
        
        content_aggregator = ContentAggregator(timeout=int(enrichment_timeout), max_retries=2)
        content_processor = ContentProcessor()
        relevance_engine = RelevanceEngine()
        
        raw_content = content_aggregator.fetch_aws_content()
        
        processed_content = {}
        total_items = 0
        
        for category, items in raw_content.items():
            if category not in requested_categories:
                continue
            
            processed_items = []
            for item in items:
                processed_item = content_processor.process_single_item(item)
                if processed_item:
                    relevance_score = relevance_engine.calculate_relevance(processed_item, user_context)
                    processed_item.relevance_score = relevance_score
                    processed_items.append(processed_item)
            
            filtered_items = content_aggregator.filter_by_services(processed_items, detected_services)
            prioritized_items = relevance_engine.prioritize_content(filtered_items, user_context)
            
            processed_content[category] = prioritized_items[:10]
            total_items += len(processed_content[category])
        
        enriched_content_data = content_aggregator.serialize_for_html(processed_content, detected_services)
        
        _info(f"✓ Content enrichment complete: {total_items} relevant items found")
        Config.set('enriched_content_data', enriched_content_data)
        Config.set('content_enrichment_enabled', True)
        
    except Exception as e:
        _warn(f"Content enrichment failed: {str(e)}")
        try:
            from utils.ContentEnrichment.error_handler import ContentEnrichmentErrorHandler
            error_handler = ContentEnrichmentErrorHandler()
            enriched_content_data = error_handler.create_empty_enrichment_data(detected_services)
            Config.set('enriched_content_data', enriched_content_data)
            Config.set('content_enrichment_enabled', False)
        except Exception as fallback_error:
            _warn(f"Failed to create fallback enrichment data: {str(fallback_error)}")
            Config.set('enriched_content_data', '{"contentData": {}, "metadata": {}, "userPreferences": {}}')
            Config.set('content_enrichment_enabled', False)
