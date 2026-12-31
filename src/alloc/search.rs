use crate::error::Result;
use std::ops::Range;

/// Returns an iterator for free addresses after the specified address.
pub fn after(
  origin: *const (),
  range: Option<Range<usize>>,
) -> impl Iterator<Item = Result<*const ()>> {
  SearchIter::new(origin, range, SearchDirection::After)
}

/// Returns an iterator for free addresses before the specified address.
pub fn before(
  origin: *const (),
  range: Option<Range<usize>>,
) -> impl Iterator<Item = Result<*const ()>> {
  SearchIter::new(origin, range, SearchDirection::Before)
}

/// Direction for the region search.
#[derive(Clone, Copy)]
enum SearchDirection {
  Before,
  After,
}

/// An iterator over free gap candidates.
struct SearchIter {
  gaps: std::vec::IntoIter<Range<usize>>,
  current: Option<Range<usize>>,
  step: usize,
  error: Option<crate::error::Error>,
}

impl SearchIter {
  fn new(origin: *const (), range: Option<Range<usize>>, direction: SearchDirection) -> Self {
    let range = range.unwrap_or(0..usize::MAX);
    let origin = origin as usize;
    let mut iter = SearchIter {
      gaps: Vec::new().into_iter(),
      current: None,
      step: if cfg!(windows) {
        64 * 1024
      } else {
        region::page::size()
      },
      error: None,
    };
    match free_gaps(&range) {
      Ok(mut gaps) => {
        match direction {
          SearchDirection::After => {
            gaps.retain(|gap| gap.start >= origin);
            gaps.sort_by_key(|gap| gap.start);
          },
          SearchDirection::Before => {
            gaps.retain(|gap| gap.end <= origin);
            gaps.sort_by_key(|gap| std::cmp::Reverse(gap.end));
          },
        }
        iter.gaps = gaps.into_iter();
      },
      Err(error) => iter.error = Some(error),
    }
    iter
  }
}

impl Iterator for SearchIter {
  type Item = Result<*const ()>;

  fn next(&mut self) -> Option<Self::Item> {
    if let Some(error) = self.error.take() {
      return Some(Err(error));
    }
    loop {
      if let Some(range) = &mut self.current {
        let candidate = align_up(range.start, self.step)?;
        if candidate < range.end {
          range.start = candidate + self.step;
          if candidate != 0 {
            return Some(Ok(candidate as *const ()));
          }
          continue;
        }
        self.current = None;
      }
      self.current = self.gaps.next();
      self.current.as_ref()?;
    }
  }
}

fn align_up(value: usize, align: usize) -> Option<usize> {
  Some(value.checked_add(align - 1)? & !(align - 1))
}

/// Computes the unmapped gaps inside a range from one snapshot of the
/// process's mapped regions.
fn free_gaps(range: &Range<usize>) -> Result<Vec<Range<usize>>> {
  if range.start >= range.end {
    return Ok(Vec::new());
  }
  let regions = region::query_range(range.start as *const u8, range.end - range.start)?;
  let mut mapped = Vec::new();
  for region in regions {
    mapped.push(region?.as_range());
  }

  let mut gaps = Vec::new();
  let mut cursor = range.start;
  for region in mapped {
    let start = region.start.max(range.start);
    let end = region.end.min(range.end);
    if end <= cursor {
      continue;
    }
    if start > cursor {
      gaps.push(cursor..start);
    }
    cursor = cursor.max(end);
    if cursor >= range.end {
      break;
    }
  }
  if cursor < range.end {
    gaps.push(cursor..range.end);
  }
  Ok(gaps)
}
