"""PHP preprocessing required by the existing AST n-gram model contract."""


def mask_html_comments(source: str) -> str:
    """Hide HTML comments outside PHP blocks while preserving line positions."""
    result = list(source)
    offset = 0
    in_php = False
    while offset < len(source):
        if not in_php and source.startswith("<!--", offset):
            end = source.find("-->", offset + 4)
            end = len(source) if end < 0 else end + 3
            for index in range(offset, end):
                if result[index] not in "\r\n":
                    result[index] = " "
            offset = end
        elif not in_php and source.startswith("<?", offset):
            in_php = True
            offset += 2
        elif in_php and source.startswith("?>", offset):
            in_php = False
            offset += 2
        else:
            offset += 1
    return "".join(result)
