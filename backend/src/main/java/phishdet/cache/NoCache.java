package phishdet.cache;

/** No CACHE_URL: nothing is cached (webapp/__init__.py:87-90). The verdicts are the same, only slower. */
public final class NoCache implements Cache {

    @Override
    public String get(String key) {
        return null;
    }

    @Override
    public void set(String key, String value, long ttlSeconds) {
    }
}
