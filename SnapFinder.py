#!/usr/bin/env python3
"""
Optimized OSINT Scanner - Fast, efficient, and scalable username reconnaissance
"""

import re
import json
import asyncio
import ssl
import certifi
import logging
from datetime import datetime
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Set, Optional, Tuple, AsyncGenerator
from pathlib import Path
from urllib.parse import urlparse
from contextlib import asynccontextmanager

import aiohttp
from bs4 import BeautifulSoup


# Configuration
class Config:
    """Centralized configuration"""
    PLATFORMS = {
        "Instagram": "https://www.instagram.com/{}",
        "Twitter": "https://twitter.com/{}",
        "TikTok": "https://www.tiktok.com/@{}",
        "GitHub": "https://github.com/{}",
        "LinkedIn": "https://www.linkedin.com/in/{}",
        "YouTube": "https://www.youtube.com/@{}",
        "Reddit": "https://www.reddit.com/user/{}",
        "Twitch": "https://www.twitch.tv/{}",
    }
    
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    ]
    
    # Performance settings
    MAX_CONCURRENT = 10
    REQUEST_TIMEOUT = 15
    RATE_LIMIT_DELAY = (0.3, 0.8)
    MAX_RETRIES = 2
    
    # Data extraction limits
    MAX_TEXT_LENGTH = 10000
    MAX_BIO_LENGTH = 500
    MAX_TITLE_LENGTH = 200


# Data structures
@dataclass(frozen=True, slots=True)
class ExtractedData:
    """Immutable container for extracted profile data"""
    emails: frozenset[str] = field(default_factory=frozenset)
    phones: frozenset[str] = field(default_factory=frozenset)
    locations: frozenset[str] = field(default_factory=frozenset)
    hashtags: frozenset[str] = field(default_factory=frozenset)


@dataclass(slots=True)
class ProfileResult:
    """Profile scan result"""
    platform: str
    url: str
    exists: bool = False
    title: str = ""
    bio: str = ""
    data: ExtractedData = field(default_factory=ExtractedData)
    verified: bool = False
    follower_count: Optional[int] = None
    confidence: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    error: Optional[str] = None


# Utilities
class PatternExtractor:
    """Optimized pattern extraction using compiled regex"""
    
    # Pre-compiled regex patterns for performance
    EMAIL_PATTERN = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
    PHONE_PATTERN = re.compile(r"\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}")
    LOCATION_PATTERN = re.compile(r"\b[A-Z][a-z]+,\s(?:[A-Z]{2}|[A-Z][a-z]+)\b")
    HASHTAG_PATTERN = re.compile(r"#[\w\u00C0-\u017F]+")
    FOLLOWER_PATTERN = re.compile(r"(\d+(?:,\d+)*)\s*followers?", re.IGNORECASE)
    
    @classmethod
    def extract_all(cls, text: str) -> ExtractedData:
        """Extract all patterns from text efficiently"""
        return ExtractedData(
            emails=frozenset(cls.EMAIL_PATTERN.findall(text)),
            phones=frozenset(cls.PHONE_PATTERN.findall(text)),
            locations=frozenset(cls.LOCATION_PATTERN.findall(text)),
            hashtags=frozenset(cls.HASHTAG_PATTERN.findall(text))
        )
    
    @classmethod
    def extract_follower_count(cls, text: str) -> Optional[int]:
        """Extract follower count"""
        match = cls.FOLLOWER_PATTERN.search(text)
        if match:
            try:
                return int(match.group(1).replace(',', ''))
            except ValueError:
                pass
        return None


class ProfileAnalyzer:
    """Analyze and score profiles"""
    
    # Platform-specific not found indicators
    NOT_FOUND_INDICATORS = {
        "Instagram": ["page not found", "user not found"],
        "Twitter": ["account doesn't exist", "suspended"],
        "GitHub": ["404", "not found"],
        "LinkedIn": ["page doesn't exist", "member not found"]
    }
    
    VERIFICATION_INDICATORS = ["verified", "badge", "✓", "check"]
    
    @classmethod
    def profile_exists(cls, platform: str, html: str) -> bool:
        """Check if profile exists based on platform indicators"""
        html_lower = html.lower()
        indicators = cls.NOT_FOUND_INDICATORS.get(platform, [])
        return not any(indicator in html_lower for indicator in indicators)
    
    @classmethod
    def is_verified(cls, html: str) -> bool:
        """Check if profile is verified"""
        html_lower = html.lower()
        return any(indicator in html_lower for indicator in cls.VERIFICATION_INDICATORS)
    
    @classmethod
    def calculate_confidence(cls, profile: ProfileResult) -> float:
        """Calculate confidence score"""
        score = 0
        
        # Content quality
        if profile.bio and len(profile.bio) > 50:
            score += 30
        if profile.title and len(profile.title) > 10:
            score += 10
            
        # Data richness
        if profile.data.emails:
            score += 25
        if profile.data.phones:
            score += 15
        if profile.data.locations:
            score += 10
            
        # Social proof
        if profile.verified:
            score += 25
        if profile.follower_count and profile.follower_count > 100:
            score += 20
            
        return min(score, 100.0)


class ContentExtractor:
    """Extract content from HTML efficiently"""
    
    @staticmethod
    def extract_title(soup: BeautifulSoup) -> str:
        """Extract page title"""
        for selector in ['title', 'meta[property="og:title"]']:
            elem = soup.select_one(selector)
            if elem:
                content = elem.string or elem.get('content', '')
                return content.strip()[:Config.MAX_TITLE_LENGTH]
        return ""
    
    @staticmethod
    def extract_bio(soup: BeautifulSoup) -> str:
        """Extract bio/description"""
        selectors = [
            'meta[name="description"]',
            'meta[property="og:description"]',
            '.bio', '.description', '.about'
        ]
        
        for selector in selectors:
            elem = soup.select_one(selector)
            if elem:
                content = elem.get('content') or elem.get_text()
                return content.strip()[:Config.MAX_BIO_LENGTH]
        return ""


# Main scanner class
class OSINTScanner:
    """Optimized OSINT scanner with async/await and connection pooling"""
    
    def __init__(self):
        self.session: Optional[aiohttp.ClientSession] = None
        self.logger = self._setup_logger()
        
    def _setup_logger(self) -> logging.Logger:
        """Setup logging"""
        logger = logging.getLogger(__name__)
        logger.setLevel(logging.INFO)
        if not logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        return logger
    
    @asynccontextmanager
    async def _get_session(self):
        """Context manager for HTTP session"""
        if self.session is None:
            ssl_context = ssl.create_default_context(cafile=certifi.where())
            connector = aiohttp.TCPConnector(
                limit=Config.MAX_CONCURRENT,
                ssl=ssl_context,
                ttl_dns_cache=300,
                use_dns_cache=True
            )
            
            timeout = aiohttp.ClientTimeout(total=Config.REQUEST_TIMEOUT)
            self.session = aiohttp.ClientSession(
                connector=connector,
                timeout=timeout
            )
        
        try:
            yield self.session
        finally:
            pass  # Keep session open for reuse
    
    async def _check_profile(self, platform: str, url: str) -> ProfileResult:
        """Check single platform profile with error handling"""
        profile = ProfileResult(platform=platform, url=url)
        
        try:
            async with self._get_session() as session:
                # Rate limiting
                await asyncio.sleep(
                    __import__('random').uniform(*Config.RATE_LIMIT_DELAY)
                )
                
                headers = {
                    'User-Agent': __import__('random').choice(Config.USER_AGENTS),
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.5',
                    'Accept-Encoding': 'gzip, deflate',
                    'Connection': 'keep-alive'
                }
                
                async with session.get(url, headers=headers) as response:
                    self.logger.info(f"Checking {platform}: {response.status}")
                    
                    if response.status in {404, 403}:
                        return profile
                    
                    if response.status != 200:
                        profile.error = f"HTTP {response.status}"
                        return profile
                    
                    html = await response.text()
                    
                    if ProfileAnalyzer.profile_exists(platform, html):
                        await self._extract_profile_data(profile, html)
                        profile.confidence = ProfileAnalyzer.calculate_confidence(profile)
                        self.logger.info(f"✅ Found: {platform} (confidence: {profile.confidence:.1f}%)")
                    
        except asyncio.TimeoutError:
            profile.error = "Timeout"
        except Exception as e:
            profile.error = str(e)[:100]
            self.logger.error(f"Error checking {platform}: {e}")
        
        return profile
    
    async def _extract_profile_data(self, profile: ProfileResult, html: str):
        """Extract data from HTML"""
        # Limit HTML processing for performance
        html_sample = html[:Config.MAX_TEXT_LENGTH]
        soup = BeautifulSoup(html_sample, 'html.parser')
        
        # Extract basic info
        profile.title = ContentExtractor.extract_title(soup)
        profile.bio = ContentExtractor.extract_bio(soup)
        profile.verified = ProfileAnalyzer.is_verified(html_sample)
        profile.exists = True
        
        # Extract patterns from combined text
        full_text = f"{profile.title} {profile.bio} {html_sample}"
        profile.data = PatternExtractor.extract_all(full_text)
        
        # Extract follower count
        profile.follower_count = PatternExtractor.extract_follower_count(html_sample)
    
    async def scan_username(self, username: str) -> List[ProfileResult]:
        """Scan username across platforms concurrently"""
        self.logger.info(f"🎯 Scanning username: {username}")
        
        # Create tasks for all platforms
        tasks = [
            self._check_profile(platform, template.format(username))
            for platform, template in Config.PLATFORMS.items()
        ]
        
        # Execute with semaphore for controlled concurrency
        semaphore = asyncio.Semaphore(Config.MAX_CONCURRENT)
        
        async def limited_check(task):
            async with semaphore:
                return await task
        
        # Run all checks concurrently
        results = await asyncio.gather(
            *[limited_check(task) for task in tasks],
            return_exceptions=True
        )
        
        # Filter valid results
        valid_results = [
            result for result in results 
            if isinstance(result, ProfileResult)
        ]
        
        self.logger.info(f"Scan completed: {len(valid_results)} platforms checked")
        return valid_results
    
    async def close(self):
        """Close HTTP session"""
        if self.session:
            await self.session.close()
            self.session = None


# Report generation
class ReportGenerator:
    """Generate and export scan reports"""
    
    @staticmethod
    def print_results(results: List[ProfileResult], username: str):
        """Print formatted results"""
        found = [r for r in results if r.exists]
        
        print(f"\n{'='*60}")
        print(f"🔍 OSINT SCAN RESULTS")
        print(f"{'='*60}")
        print(f"🎯 Target: {username}")
        print(f"📊 Found: {len(found)}/{len(results)} profiles")
        
        if found:
            avg_confidence = sum(p.confidence for p in found) / len(found)
            print(f"📈 Avg Confidence: {avg_confidence:.1f}%")
            
            # Sort by confidence
            found.sort(key=lambda x: x.confidence, reverse=True)
            
            print(f"\n🎯 PROFILES FOUND:")
            print("-" * 50)
            
            for i, profile in enumerate(found, 1):
                status = "✅" if profile.verified else "🔍"
                print(f"\n[{i}] {status} {profile.platform}")
                print(f"    URL: {profile.url}")
                print(f"    Confidence: {profile.confidence:.1f}%")
                
                if profile.title:
                    print(f"    Title: {profile.title[:60]}...")
                
                # Show data summary
                data_summary = []
                if profile.data.emails:
                    data_summary.append(f"📧 {len(profile.data.emails)}")
                if profile.data.phones:
                    data_summary.append(f"📞 {len(profile.data.phones)}")
                if profile.data.locations:
                    data_summary.append(f"📍 {len(profile.data.locations)}")
                
                if data_summary:
                    print(f"    Data: {' | '.join(data_summary)}")
    
    @staticmethod
    def export_json(results: List[ProfileResult], username: str) -> Path:
        """Export results to JSON"""
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        filename = Path(f"{username}_osint_{timestamp}.json")
        
        # Convert to serializable format
        export_data = {
            'metadata': {
                'username': username,
                'timestamp': datetime.utcnow().isoformat(),
                'total_scanned': len(results),
                'profiles_found': len([r for r in results if r.exists])
            },
            'results': [
                {
                    **asdict(result),
                    'data': {
                        'emails': list(result.data.emails),
                        'phones': list(result.data.phones),
                        'locations': list(result.data.locations),
                        'hashtags': list(result.data.hashtags),
                    }
                }
                for result in results if result.exists
            ]
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(export_data, f, indent=2, ensure_ascii=False)
        
        return filename


# Utility functions
def extract_username(input_str: str) -> str:
    """Extract username from input (URL or plain username)"""
    if input_str.startswith(('http://', 'https://')):
        try:
            parsed = urlparse(input_str)
            path_parts = [p for p in parsed.path.strip("/").split("/") if p]
            username = path_parts[-1] if path_parts else ""
        except Exception:
            username = input_str
    else:
        username = input_str
    
    return username.replace("@", "").strip()


# Main execution
async def main():
    """Main execution function"""
    print("""

          ......:.........................................................................          
          ........:..............::::.......:.::......:...:=@@@@@@@*-:................:...          
          ..................:-+#@@@@@@%#*++=-:.:..:::::::=@@@@@@@@@@@@=:.........:........          
          ................:*%@@@@@@@@***######=+#%%@@@@%%@@=+@@@@@@@@@@+:.................          
          .............:+@@@@@@@@@@@#+*****++@@@@@@@@@@@@@+=**@@@@@@@@@@%::..:............          
          .........::+%@@@@@@@@@@@##****+=+###@@@@@@@@+++*#***#@@@@@@@@@@@=:..............          
          ......:-#%@@@@@@@@@@@@%#*:::.:-%=++#@@@@@@@@+++++@@%*@@@@@@@@@@@@*:.........:...          
          ....:*@@@@@@@@@@@@@@@%#+:....+@@@@@@@#*@@@@@@@@@@@@@%#@@@@@@@@@@@@#:...:........          
          .:+%@@@@@@@@@@@@@@@%##+:....-@@@@@@@@@@@@@@@@@@@@@@@###@@@@@@@@@@@@#:...........          
          *@@@@@@@@@@@@@@@@%%##-::..::%@@@@@@%#**+++*#%@@@@@@@@%+@@@@@@@@@@@@@#:..........          
          @@@@@@@@@@@@@@@%%##+:.....-@@@@@+=---=====-----=%@@@@@#+@@@@@@@@@@@@@%:.........          
          @@@@@@@@@@@@%####*::.....:#@@@+:-===:-====-====---=@@@@+@@@@@@@@@@@@@@@-........          
          @%@@@@@@@@%%###+:........:@@*::-=-::===-====-====-=-=%##*@@@@@@@@@@@@@@@=:......          
          @@@@@%%#####=-:.........:+@#=:--==::-=+=++++=-==--==--*%*%@@@@@@@@@@@@@@%+......          
          %%#####*=::.............:#%+==---=-:-#%%%@@@@%%#====-::-%+@@@@@@@@@@@@@%@%=:....          
          *+=::::::...............:@+*##+---=----------==+==--:::-=%+%#@@@@@@@@@@@@%#=:...          
          .........:..............:%###*###+==-----=-=--------=*##*#**###%@@@@@@@@@@@#-:..          
          .....:...................:-##++*#####+*%=++++++==+*#######+=####%@@@@@@@@@@##:..          
          ......:.............:.....:.:::--#@@%***@@@@@@+----------%@##*####@@@@@%#%###=:.          
          .......:...............:..::=#%%@#%@*+%@@@@@%=--*%#*+#+#@@@%*=*###############::          
          ..........................:::-#@@@%=#@@@@@#=---+*==%%@@@@%%#**+**#############-:          
          ...................:......-##=-%@@#-=%@@@=----=#%@@@@@@@@@@@%####*%@%#########-:          
          ......................::-:=###=-*%%*--+*#+---+@@@@-+-#@@@@%@@%#####-#%#######*::          
          ............:..:......---:=##*#+-+*#+%@@@@*-=@@@%#%=@@@@@@@@%=-======--+*###+:..          
          .........:............:--=#*==+%*-=+*@@@@%--%@@@@@%#@@@@@@@#+---======-:..::....          
          ..........:..:.......:-=-#=+:*@@@%--#@@@@=-+@@@@@@@*%@@@@%%@%+*+-----=-:........          
          .........:.......:..:-+-#**=+@@@%%%--%@@%--@@@@@@@@%=##@@@@@@#--+-=+===-:.......          
                                                                                                    
                         SnapChat Doxing Tool Developer: Skeetlsd                                                                                                                   
    """)
    
    # Get input
    user_input = input("Enter username or profile URL: ").strip()
    if not user_input:
        print("❌ No input provided")
        return
    
    username = extract_username(user_input)
    if not username:
        print("❌ Invalid username")
        return
    
    scanner = OSINTScanner()
    
    try:
        print(f"\n🚀 Starting scan for: {username}")
        
        # Run scan
        results = await scanner.scan_username(username)
        
        # Generate reports
        ReportGenerator.print_results(results, username)
        
        # Export JSON if profiles found
        found_profiles = [r for r in results if r.exists]
        if found_profiles:
            json_file = ReportGenerator.export_json(results, username)
            print(f"\n📁 Report exported: {json_file}")
        
        print(f"\n✅ Scan completed!")
        print("⚠️ Use responsibly and ethically")
        
    except KeyboardInterrupt:
        print("\n⚠️ Scan interrupted")
    except Exception as e:
        print(f"\n❌ Error: {e}")
    finally:
        await scanner.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n👋 Goodbye!")